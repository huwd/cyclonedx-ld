"""Save a snapshot of the OSV advisories that concern the packages in some SBOMs.

For each package in the SBOMs, by purl without version or qualifiers, this
asks OSV's batch query API which advisories mention it, then saves each
advisory's full record as OUT-DIR/ID.json, and an index of what it fetched
and when as OUT-DIR/snapshot.json: each advisory's revision, by its modified
time, and the packages it was found for. Advisories are fetched for every version
of a package, not only the versions in the SBOMs, so that a matcher has
something to get wrong.

Usage: python3 fetch_osv.py OUT-DIR SBOM.cdx.json...
"""

import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

API = "https://api.osv.dev/v1"
HEADERS = {"Content-Type": "application/json", "User-Agent": "security-ld-experiment"}


def post(path: str, body: dict) -> dict:
    req = urllib.request.Request(f"{API}/{path}", json.dumps(body).encode(), HEADERS)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def get(path: str) -> dict:
    req = urllib.request.Request(f"{API}/{path}", headers=HEADERS)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def purls(path: str) -> set[str]:
    with open(path, encoding="utf-8") as f:
        bom = json.load(f)
    components = bom.get("components", []) + [
        c for i in bom.get("inventories", []) for c in [i.get("subject", {})] + i.get("components", [])
    ]
    found = set()
    for c in components:
        purl = c.get("purl") or next(
            (i["value"] for p in c.get("identifiers", []) for i in p.get("identities", []) if i.get("scheme") == "purl"),
            None,
        )
        if purl and not purl.startswith("pkg:generic/"):
            found.add(purl.split("?")[0].split("#")[0].rsplit("@", 1)[0])
    return found


def main(out: str, *sboms: str) -> None:
    os.makedirs(out, exist_ok=True)
    packages = sorted(set().union(*(purls(s) for s in sboms)))
    ids: dict[str, set[str]] = {}
    for start in range(0, len(packages), 500):
        batch = packages[start : start + 500]
        queries = [{"package": {"purl": p}} for p in batch]
        while queries:
            results = post("querybatch", {"queries": queries})["results"]
            again = []
            for query, result in zip(queries, results):
                for vuln in result.get("vulns", []):
                    ids.setdefault(vuln["id"], set()).add(query["package"]["purl"])
                if result.get("next_page_token"):
                    again.append({**query, "page_token": result["next_page_token"]})
            queries = again
    modified = {}
    for vid in sorted(ids):
        record = get(f"vulns/{vid}")
        modified[vid] = record["modified"]
        with open(os.path.join(out, f"{vid}.json"), "w", encoding="utf-8") as f:
            json.dump(record, f, indent=1, sort_keys=True)
    snapshot = {
        "fetched": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "source": API,
        "packages": len(packages),
        "advisories": {vid: {"modified": modified[vid], "packages": sorted(ps)} for vid, ps in sorted(ids.items())},
    }
    with open(os.path.join(out, "snapshot.json"), "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=1)
    print(f"{out}: {len(ids)} advisories for {len(packages)} packages", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1], *sys.argv[2:])
