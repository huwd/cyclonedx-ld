"""Compare the matcher's matches with osv-scanner's and grype's findings.

The same vulnerability can have several IDs: a GHSA, a PYSEC and a CVE, for
example. So each ID is put in a group with its aliases, taken from the OSV
snapshot and from what each tool reports, and findings are compared as
(package purl without qualifiers, group) pairs.

Prints, for each app, how many pairs each source found, how many all three
agree on, and every pair that a source is missing, as Markdown.

Usage: python3 compare_matches.py OSV-DIR MATCHES.nq INVENTORY-DIR REF-DIR APP...

INVENTORY-DIR holds APP.nq for each app, and REF-DIR holds osv-scanner's
and grype's JSON output for it, as APP.osv-scanner.json and APP.grype.json.
"""

import json
import os
import sys

import pyoxigraph as ox

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osv_to_rdf import package_purl  # noqa: E402

SLD = "https://security-ld.invalid/vocab#"


class Groups:
    """Union-find over advisory IDs."""

    def __init__(self):
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def join(self, *ids: str) -> None:
        ids = [i for i in ids if i]
        for other in ids[1:]:
            self.parent[self.find(other)] = self.find(ids[0])

    def name(self, x: str) -> str:
        root = self.find(x)
        members = sorted(k for k in self.parent if self.find(k) == root)
        return next((m for m in members if m.startswith("GHSA-")), members[0])


def bare(purl: str) -> str:
    return purl.split("?")[0].split("#")[0]


def main(osv_dir: str, matches: str, inv_dir: str, ref_dir: str, *apps: str) -> None:
    groups = Groups()
    for name in os.listdir(osv_dir):
        if name.endswith(".json") and name != "snapshot.json":
            with open(os.path.join(osv_dir, name), encoding="utf-8") as f:
                record = json.load(f)
            groups.join(record["id"], *record.get("aliases", []))

    store = ox.Store()
    with open(matches, "rb") as f:
        store.load(f, ox.RdfFormat.N_QUADS)
    ours_all = {
        (bare(r["p"].value), r["a"].value.rsplit("/", 1)[-1])
        for r in store.query(f"SELECT ?p ?a WHERE {{ GRAPH ?g {{ ?m <{SLD}package> ?p ; <{SLD}advisory> ?a }} }}")
    }

    for app in apps:
        inv = ox.Store()
        with open(os.path.join(inv_dir, f"{app}.nq"), "rb") as f:
            inv.load(f, ox.RdfFormat.N_QUADS)
        purls = {
            bare(r["p"].value)
            for r in inv.query("SELECT ?p WHERE { GRAPH ?g { ?x <https://spdx.org/rdf/3.0.1/terms/Software/packageUrl> ?p } }")
        }

        sources: dict[str, set[tuple[str, str]]] = {"matcher": {(p, a) for p, a in ours_all if p in purls}}

        with open(os.path.join(ref_dir, f"{app}.osv-scanner.json"), encoding="utf-8") as f:
            osv = json.load(f)
        found = set()
        for result in osv.get("results", []):
            for pkg in result.get("packages", []):
                p = pkg["package"]
                purl = f"{package_purl(p)}@{p['version']}"
                for v in pkg.get("vulnerabilities", []):
                    groups.join(v["id"], *v.get("aliases", []))
                    found.add((purl, v["id"]))
        sources["osv-scanner"] = found

        with open(os.path.join(ref_dir, f"{app}.grype.json"), encoding="utf-8") as f:
            grype = json.load(f)
        found = set()
        for m in grype.get("matches", []):
            vid = m["vulnerability"]["id"]
            groups.join(vid, *(r["id"] for r in m.get("relatedVulnerabilities", [])))
            found.add((bare(m["artifact"]["purl"]), vid))
        sources["grype"] = found

        grouped = {s: {(p, groups.name(a)) for p, a in pairs} for s, pairs in sources.items()}
        union = set().union(*grouped.values())
        everyone = set.intersection(*grouped.values())

        print(f"### {app}\n")
        print("| Source | Findings (package, vulnerability) | Missing from this source |")
        print("| --- | --- | --- |")
        for s, pairs in grouped.items():
            print(f"| {s} | {len(pairs)} | {len(union - pairs)} |")
        print(f"\nAll three agree on {len(everyone)} of {len(union)}.\n")
        if union != everyone:
            print("| Package | Vulnerability | " + " | ".join(grouped) + " |")
            print("| --- | --- | " + " | ".join("---" for _ in grouped) + " |")
            for p, a in sorted(union - everyone):
                print(f"| `{p}` | {a} | " + " | ".join("yes" if (p, a) in grouped[s] else "" for s in grouped) + " |")
            print()


if __name__ == "__main__":
    main(*sys.argv[1:])
