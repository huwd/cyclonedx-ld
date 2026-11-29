"""Match the packages in an inventory graph against an advisory graph.

Reads N-Quads files: SBOMs loaded by experiment 0001's to_nquads.py (the
inventory), and advisories from osv_to_rdf.py. For every distinct package
purl in the inventory, it finds the advisories for that package, without
version or qualifiers, and decides whether the version is affected:

- by the advisory's explicit list of affected versions, if it has one
- by each SEMVER or ECOSYSTEM range, evaluated as OSV's schema describes,
  with univers providing each ecosystem's version ordering

GIT ranges are skipped: they name commits, which an SBOM from a lockfile
doesn't record.

Each match is one resource in the graph urn:security-ld:matches, named by
a hash of the purl and the advisory ID, so a later revision of the same
advisory, or a re-run, gives the same IRI. It records the revision, which
method matched (the version list, a range, or both) and which range.

A match is about a purl, not an SBOM: every SBOM that names that purl
shares it, and queries join matches to SBOMs through the purl.

Usage: python3 match.py OUTPUT.nq INPUT.nq...
"""

import hashlib
import sys
from datetime import datetime, timezone

import pyoxigraph as ox
from univers import versions

OSV = "https://security-ld.invalid/osv#"
SLD = "https://security-ld.invalid/vocab#"
XSD = "http://www.w3.org/2001/XMLSchema#"
MATCHES = ox.NamedNode("urn:security-ld:matches")
MATCHER = "security-ld experiment 0003 matcher, univers 32"

ORDERING = {
    "npm": versions.SemverVersion,
    "PyPI": versions.PypiVersion,
    "RubyGems": versions.RubygemsVersion,
}

INVENTORY = """
PREFIX spdxsw: <https://spdx.org/rdf/3.0.1/terms/Software/>
SELECT DISTINCT ?purl WHERE { GRAPH ?g { ?p spdxsw:packageUrl ?purl } }
"""

AFFECTED = f"""
PREFIX osv: <{OSV}>
SELECT ?adv ?id ?revision ?aff ?ecosystem ?package ?withdrawn WHERE {{
  GRAPH ?revision {{
    ?adv osv:id ?id ; osv:affects ?aff .
    ?aff osv:ecosystem ?ecosystem ; osv:package ?package .
    OPTIONAL {{ ?adv osv:withdrawn ?withdrawn }}
  }}
}}
"""

VERSIONS = f"PREFIX osv: <{OSV}> SELECT ?aff ?v WHERE {{ GRAPH ?g {{ ?aff osv:affectedVersion ?v }} }}"

RANGES = f"""
PREFIX osv: <{OSV}>
SELECT ?aff ?range ?type ?index ?kind ?value WHERE {{
  GRAPH ?g {{
    ?aff osv:range ?range . ?range osv:rangeType ?type ; osv:event ?event .
    ?event osv:eventIndex ?index ; ?kind ?value .
    FILTER (?kind IN (osv:introduced, osv:fixed, osv:last_affected, osv:limit))
  }}
}} ORDER BY ?range ?index
"""


def split_purl(purl: str) -> tuple[str, str] | None:
    """Return the purl without version or qualifiers, and the version."""
    base = purl.split("?")[0].split("#")[0]
    at = base.rfind("@")
    if at <= base.find("/") + 1:  # no version, or only an unencoded npm scope
        return None
    return base[:at], base[at + 1 :]


def in_range(version, events: list[tuple[str, str]], ordering) -> bool:
    """OSV's evaluation: the last event at or below the version decides."""

    zero = [e for e in events if e[1] == "0"]
    rest = sorted((e for e in events if e[1] != "0"), key=lambda e: ordering(e[1]))
    affected = False
    for kind, value in zero + rest:
        if kind == "introduced" and (value == "0" or ordering(value) <= version):
            affected = True
        elif kind == "fixed" and ordering(value) <= version:
            affected = False
        elif kind == "last_affected" and ordering(value) < version:
            affected = False
    return affected


def main(target: str, *sources: str) -> None:
    store = ox.Store()
    for source in sources:
        with open(source, "rb") as f:
            store.load(f, ox.RdfFormat.N_QUADS)

    inventory: dict[str, list[tuple[str, str]]] = {}
    for row in store.query(INVENTORY):
        split = split_purl(row["purl"].value)
        if split:
            inventory.setdefault(split[0], []).append((row["purl"].value, split[1]))

    out = ox.Store()
    now = ox.Literal(datetime.now(timezone.utc).replace(microsecond=0).isoformat(), datatype=ox.NamedNode(XSD + "dateTime"))
    evaluated = unparsable = 0
    found: dict[str, set[str]] = {}

    for row in store.query(AFFECTED):
        package, ecosystem = row["package"].value, row["ecosystem"].value
        if package not in inventory or row["withdrawn"] is not None or ecosystem not in ORDERING:
            continue
        ordering = ORDERING[ecosystem]
        listed = {r["v"].value for r in store.query(VERSIONS, substitutions={ox.Variable("aff"): row["aff"]})}
        ranges: dict[ox.NamedNode, tuple[str, list]] = {}
        for r in store.query(RANGES, substitutions={ox.Variable("aff"): row["aff"]}):
            ranges.setdefault(r["range"], (r["type"].value, []))[1].append((r["kind"].value.removeprefix(OSV), r["value"].value))

        for purl, version in inventory[package]:
            try:
                parsed = ordering(version)
            except Exception:  # an SBOM version the ecosystem's rules can't read
                unparsable += 1
                continue
            hits = []
            for rng, (kind, events) in ranges.items():
                if kind in ("SEMVER", "ECOSYSTEM"):
                    evaluated += 1
                    try:
                        if in_range(parsed, events, ordering):
                            hits.append(rng)
                    except Exception:
                        unparsable += 1
            by_list = version in listed
            if not hits and not by_list:
                continue
            match = ox.NamedNode("urn:security-ld:match:" + hashlib.sha256(f"{purl} {row['id'].value}".encode()).hexdigest()[:24])

            def add(p, o):
                out.add(ox.Quad(match, ox.NamedNode(p), o, MATCHES))

            add("http://www.w3.org/1999/02/22-rdf-syntax-ns#type", ox.NamedNode(SLD + "Match"))
            add(SLD + "package", ox.Literal(purl, datatype=ox.NamedNode(XSD + "anyURI")))
            add(SLD + "advisory", row["adv"])
            add(SLD + "advisoryRevision", row["revision"])
            add(SLD + "matchedBy", ox.Literal(MATCHER))
            add(SLD + "matchedAt", now)
            add(SLD + "byVersionList", ox.Literal(str(by_list).lower(), datatype=ox.NamedNode(XSD + "boolean")))
            for rng in hits:
                add(SLD + "byRange", rng)
            found.setdefault(purl, set()).add(row["id"].value)

    with open(target, "wb") as f:
        out.dump(f, ox.RdfFormat.N_QUADS)
    print(
        f"{target}: {sum(map(len, found.values()))} matches for {len(found)} of "
        f"{sum(map(len, inventory.values()))} package versions; {evaluated} ranges evaluated, "
        f"{unparsable} versions or ranges unparsable",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main(sys.argv[1], *sys.argv[2:])
