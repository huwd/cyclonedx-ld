"""Turn OSV advisory records into N-Quads: the advisory graph.

Each advisory revision goes into its own named graph,
urn:security-ld:osv:ID@MODIFIED, so that a match can say which revision it
came from, and a later revision can sit beside an earlier one.

The advisory's IRI is its page on osv.dev. A CVE alias is its NVD page, as
declarative_laptop's triage already names CVEs, and any other alias is its
osv.dev page. Each affected package and each range get IRIs under the
advisory's, so a match can point at the exact range that matched.

Terms are in a placeholder namespace, https://security-ld.invalid/osv#,
until the project's namespace is decided.

Usage: python3 osv_to_rdf.py OSV-DIR OUTPUT.nq
"""

import json
import os
import re
import sys

import pyoxigraph as ox

OSV = "https://security-ld.invalid/osv#"
XSD = "http://www.w3.org/2001/XMLSchema#"
RDF_TYPE = ox.NamedNode("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")


def term(name: str) -> ox.NamedNode:
    return ox.NamedNode(OSV + name)


def advisory_iri(vid: str) -> ox.NamedNode:
    if vid.startswith("CVE-"):
        return ox.NamedNode(f"https://nvd.nist.gov/vuln/detail/{vid}")
    return ox.NamedNode(f"https://osv.dev/vulnerability/{vid}")


def package_purl(package: dict) -> str | None:
    """The purl, without version, that an SBOM would use for this package."""
    eco, name = package.get("ecosystem"), package.get("name", "")
    if eco == "npm":
        return "pkg:npm/" + name.replace("@", "%40", 1) if name.startswith("@") else f"pkg:npm/{name}"
    if eco == "PyPI":
        return "pkg:pypi/" + re.sub(r"[-_.]+", "-", name).lower()
    if eco == "RubyGems":
        return f"pkg:gem/{name}"
    return package.get("purl")


def literal(value: str, datatype: str | None = None) -> ox.Literal:
    return ox.Literal(value, datatype=ox.NamedNode(XSD + datatype)) if datatype else ox.Literal(value)


def convert(record: dict, store: ox.Store) -> None:
    vid = record["id"]
    adv = advisory_iri(vid)
    graph = ox.NamedNode(f"urn:security-ld:osv:{vid}@{record['modified']}")

    def add(s, p, o):
        store.add(ox.Quad(s, p, o, graph))

    add(adv, RDF_TYPE, term("Advisory"))
    add(adv, term("id"), literal(vid))
    add(adv, term("revision"), graph)
    for key in ("published", "modified", "withdrawn"):
        if key in record:
            add(adv, term(key), literal(record[key], "dateTime"))
    if "summary" in record:
        add(adv, term("summary"), literal(record["summary"]))
    for alias in record.get("aliases", []):
        add(adv, term("alias"), advisory_iri(alias))
    for s in record.get("severity", []):
        node = ox.BlankNode()
        add(adv, term("severity"), node)
        add(node, term("scoreType"), literal(s["type"]))
        add(node, term("score"), literal(s["score"]))

    for i, affected in enumerate(record.get("affected", [])):
        aff = ox.NamedNode(f"{adv.value}#affected-{i}")
        add(adv, term("affects"), aff)
        package = affected.get("package", {})
        add(aff, term("ecosystem"), literal(package.get("ecosystem", "")))
        add(aff, term("packageName"), literal(package.get("name", "")))
        purl = package_purl(package)
        if purl:
            add(aff, term("package"), literal(purl, "anyURI"))
        for version in affected.get("versions", []):
            add(aff, term("affectedVersion"), literal(version))
        for j, r in enumerate(affected.get("ranges", [])):
            rng = ox.NamedNode(f"{adv.value}#affected-{i}-range-{j}")
            add(aff, term("range"), rng)
            add(rng, term("rangeType"), literal(r["type"]))
            for k, event in enumerate(r.get("events", [])):
                ev = ox.NamedNode(f"{rng.value}-event-{k}")
                add(rng, term("event"), ev)
                add(ev, term("eventIndex"), literal(str(k), "integer"))
                for kind, value in event.items():
                    add(ev, term(kind), literal(value))


def main(source: str, target: str) -> None:
    store = ox.Store()
    count = 0
    for name in sorted(os.listdir(source)):
        if name.endswith(".json") and name != "snapshot.json":
            with open(os.path.join(source, name), encoding="utf-8") as f:
                convert(json.load(f), store)
            count += 1
    with open(target, "wb") as f:
        store.dump(f, ox.RdfFormat.N_QUADS)
    print(f"{target}: {count} advisories, {len(store)} quads", file=sys.stderr)


if __name__ == "__main__":
    main(*sys.argv[1:3])
