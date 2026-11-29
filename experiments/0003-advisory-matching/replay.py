"""Replay advisory history against fixed SBOMs, to compare matching designs.

Pass 2 of experiment 0003. It reads the history of GitHub's reviewed
advisories and PyPA's advisories from partial clones of their Git
repositories, from the oldest commit in each clone to a pinned commit, and
replays every change that concerns a package in the inventory, in commit
order:

- It keeps the matches up to date incrementally, re-evaluating only the
  advisory that changed, and checks at the end that the result equals a
  full re-match of the final state.
- It counts the range evaluations each design would need, for several
  polling periods: incremental matching evaluates only advisories changed
  since the last poll, while a scheduled full re-match evaluates every
  relevant advisory on every run.
- It triages each vulnerability once for each package, a day after its
  first match appears, or at the start for matches that already existed: a
  match under an alias of an ID already triaged for that package isn't
  triaged again, as a person wouldn't. It writes the final matches and the
  triage statements as N-Quads, so `queries/triage-status.rq` can say which
  statements still hold, which need re-review, and which lost their match.

The inventory is fixed: the SBOMs don't change during the replay.

Usage: python3 replay.py OUT-DIR GHSA-REPO PYPA-REPO INVENTORY.nq...
"""

import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

import pyoxigraph as ox
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from match import INVENTORY, ORDERING, in_range, split_purl  # noqa: E402
from osv_to_rdf import package_purl  # noqa: E402

SLD = "https://security-ld.invalid/vocab#"
XSD = "http://www.w3.org/2001/XMLSchema#"
DAY = 86400
PERIODS = {"5 minutes": 300, "15 minutes": 900, "1 hour": 3600, "1 day": DAY}
SOURCES = {"ghsa": "advisories/github-reviewed/", "pypa": "vulns/"}


def git(repo: str, *args: str) -> str:
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True, env=env).stdout


def fetch_missing(repo: str, specs: list[str]) -> None:
    """Fetch, in one request, the blobs a partial clone doesn't have yet.

    `git backfill` doesn't work in a shallow clone, and fetching each blob
    when it's first read would make one request per blob.
    """
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    check = subprocess.run(
        ["git", "-C", repo, "cat-file", "--batch-check=%(objectname)"],
        input="".join(s + "\n" for s in specs).encode(), capture_output=True, check=True, env=env,
    ).stdout.decode().splitlines()
    missing = [s for s, line in zip(specs, check) if line.endswith(" missing")]
    if not missing:
        return
    oids = subprocess.run(
        ["git", "-C", repo, "rev-parse", *missing], capture_output=True, check=True, text=True, env=env
    ).stdout
    subprocess.run(
        ["git", "-C", repo, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--recurse-submodules=no",
         "--filter=blob:none", "--stdin", "origin"],
        input=oids.encode(), check=True,
    )
    print(f"{repo}: fetched {len(missing)} advisory revisions", file=sys.stderr)


def read_blobs(repo: str, specs: list[str]) -> dict[str, bytes]:
    """Read many `commit:path` objects in one `git cat-file --batch`."""
    fetch_missing(repo, specs)
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    proc = subprocess.run(
        ["git", "-C", repo, "cat-file", "--batch"],
        input="".join(s + "\n" for s in specs).encode(),
        capture_output=True,
        check=True,
        env=env,
    )
    out, data, i = {}, proc.stdout, 0
    for spec in specs:
        end = data.index(b"\n", i)
        header = data[i:end].split()
        if header[-1] == b"missing":
            raise RuntimeError(f"{repo}: {spec} isn't in the clone")
        size = int(header[2])
        out[spec] = data[end + 1 : end + 1 + size]
        i = end + 1 + size + 1
    return out


def parse(path: str, data: bytes) -> dict:
    if path.endswith(".json"):
        return json.loads(data)
    # BaseLoader keeps every value a string: the default loader reads an
    # unquoted version such as 1.10 as the number 1.1.
    return yaml.load(data, Loader=yaml.BaseLoader)


def advisory_id(path: str) -> str:
    return os.path.basename(path).rsplit(".", 1)[0]


def wanted(path: str, source: str) -> bool:
    return path.startswith(SOURCES[source]) and path.endswith((".json", ".yaml"))


def evaluate(record: dict | None, inventory: dict[str, list[tuple[str, str]]]):
    """Return {purl: range digest} for each affected inventory version, and the work done."""
    if not record or record.get("withdrawn"):
        return {}, 0
    found, work = {}, 0
    for affected in record.get("affected", []):
        package = affected.get("package", {})
        ordering = ORDERING.get(package.get("ecosystem"))
        base = package_purl(package)
        if not ordering or base not in inventory:
            continue
        ranges = [r for r in affected.get("ranges", []) if r.get("type") in ("SEMVER", "ECOSYSTEM")]
        digest = hashlib.sha256(json.dumps([ranges, sorted(affected.get("versions", []))], sort_keys=True).encode()).hexdigest()[:16]
        listed = set(affected.get("versions", []))
        for purl, version in inventory[base]:
            work += len(ranges)
            try:
                parsed = ordering(version)
                hit = version in listed or any(
                    in_range(parsed, [(k, v) for e in r["events"] for k, v in e.items()], ordering) for r in ranges
                )
            except Exception:
                hit = False
            if hit:
                found[purl] = digest
    return found, work


def mentions(record: dict | None, packages: set[str]) -> bool:
    return bool(record) and any(package_purl(a.get("package", {})) in packages for a in record.get("affected", []))


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")


def main(out: str, ghsa: str, pypa: str, *inventories: str) -> None:
    store = ox.Store()
    for path in inventories:
        with open(path, "rb") as f:
            store.load(f, ox.RdfFormat.N_QUADS)
    inventory: dict[str, list[tuple[str, str]]] = {}
    for row in store.query(INVENTORY):
        split = split_purl(row["purl"].value)
        if split:
            inventory.setdefault(split[0], []).append((row["purl"].value, split[1]))
    packages = set(inventory)

    # Each advisory's state at the start, and every later change, from both repositories.
    start_state: dict[str, dict | None] = {}
    events: list[tuple[int, str, dict | None]] = []
    pins = {}
    for source, repo in (("ghsa", ghsa), ("pypa", pypa)):
        with open(os.path.join(repo, ".git", "shallow"), encoding="utf-8") as f:
            boundary = f.read().split()[0]
        head = git(repo, "rev-parse", "HEAD").strip()
        pins[source] = {"from": boundary, "from_time": git(repo, "log", "-1", "--format=%cI", boundary).strip(), "to": head}
        files = [p for p in git(repo, "ls-tree", "-r", "--name-only", boundary, SOURCES[source]).splitlines() if wanted(p, source)]
        blobs = read_blobs(repo, [f"{boundary}:{p}" for p in files])
        for p in files:
            start_state[advisory_id(p)] = parse(p, blobs[f"{boundary}:{p}"])

        log = git(repo, "log", "--reverse", "--no-renames", "--format=C %H %ct", "--name-status", f"{boundary}..{head}", "--", SOURCES[source])
        changes: list[tuple[int, str, str, str]] = []  # time, commit, path, kind
        commit = when = None
        for line in log.splitlines():
            if line.startswith("C "):
                _, commit, ct = line.split()
                when = int(ct)
            elif line:
                # Without rename detection, which needs every file's contents,
                # a renamed advisory is a deletion and an addition, as an ID
                # change is in effect.
                status, path = line.split("\t")
                changes.append((when, commit, path, status[0]))
        changes = [c for c in changes if wanted(c[2], source)]
        blobs = read_blobs(repo, [f"{c}:{p}" for _, c, p, k in changes if k != "D"])
        for when, c, p, kind in changes:
            events.append((when, advisory_id(p), None if kind == "D" else parse(p, blobs[f"{c}:{p}"])))
    events.sort(key=lambda e: e[0])

    relevant = {i for i, r in start_state.items() if mentions(r, packages)} | {i for _, i, r in events if mentions(r, packages)}
    events = [e for e in events if e[1] in relevant]
    # The window starts when both repositories' histories have begun. Changes
    # in one repository before then are part of the starting state.
    start = max(datetime.fromisoformat(p["from_time"]).timestamp() for p in pins.values())
    for when, i, record in events:
        if when <= start:
            start_state[i] = record
    events = [e for e in events if e[0] > start]
    end = max(e[0] for e in events)

    state = {i: start_state.get(i) for i in relevant}
    matches: dict[tuple[str, str], dict] = {}  # (purl, id) -> revision, digest, since
    cost: dict[str, int] = {}
    for i, record in state.items():
        found, cost[i] = evaluate(record, inventory)
        for purl, digest in found.items():
            matches[(purl, i)] = {"revision": record["modified"], "digest": digest, "since": start}

    at_start = len(matches)
    triage: dict[tuple[str, str], dict] = {k: {"at": start, **v} for k, v in matches.items()}
    pending: dict[tuple[str, str], float] = {}
    outcomes = {"new match": 0, "match removed": 0, "match kept, ranges changed": 0, "no effect on matches": 0}
    timeline: list[tuple[int, str, int]] = []
    total_cost: list[tuple[int, int]] = [(int(start), sum(cost.values()))]

    def aliases(i: str) -> set[str]:
        own = set((state.get(i) or {}).get("aliases", []))
        return own | {j for j, r in state.items() if i in (r or {}).get("aliases", [])}

    removals: list[dict] = []
    for when, i, record in events:
        for key, due in sorted(pending.items(), key=lambda x: x[1]):
            if due > when:
                continue
            purl, vid = key
            if key in matches and not any((purl, a) in triage for a in aliases(vid)):
                triage[key] = {"at": due, **matches[key]}
            del pending[key]
        before = {k: v for k, v in matches.items() if k[1] == i}
        found, cost[i] = evaluate(record, inventory)
        state[i] = record
        after = {(purl, i): digest for purl, digest in found.items()}
        for key in before.keys() - after.keys():
            reason = "file deleted" if record is None else "withdrawn" if record.get("withdrawn") else "ranges no longer include the version"
            removals.append({"match": key, "reason": reason, "lasted": when - matches[key]["since"], "triaged": key in triage})
            del matches[key]
        for key, digest in after.items():
            previous = matches.get(key)
            matches[key] = {"revision": record["modified"], "digest": digest, "since": previous["since"] if previous else when}
            if not previous:
                pending[key] = when + DAY
        if after.keys() - before.keys():
            outcomes["new match"] += 1
        elif before.keys() - after.keys():
            outcomes["match removed"] += 1
        elif any(before[k]["digest"] != after[k] for k in after):
            outcomes["match kept, ranges changed"] += 1
        else:
            outcomes["no effect on matches"] += 1
        timeline.append((when, i, cost[i]))
        total_cost.append((when, sum(cost.values())))

    # A full re-match of the final state must equal the incremental result.
    t0 = time.perf_counter()
    full = {(purl, i) for i, r in state.items() for purl in evaluate(r, inventory)[0]}
    full_seconds = time.perf_counter() - t0
    assert full == set(matches), "incremental matching drifted from a full re-match"

    print(f"Window: {iso(start)} to the last relevant change, {iso(end)}: {(end - start) / DAY:.0f} days")
    for source, p in pins.items():
        print(f"- {source}: {p['from'][:12]} to {p['to'][:12]}")
    print(f"\n{len(relevant)} advisories concern the inventory's {len(packages)} packages; {len(events)} changes to them in the window.\n")
    print("| What a change did to the matches | Changes |\n| --- | --- |")
    for k, v in outcomes.items():
        print(f"| {k} | {v} |")
    print(f"\nMatches at the start: {at_start}; at the end: {len(matches)}; triage statements made: {len(triage)}.")
    print("The incremental result equals a full re-match of the final state.")
    if removals:
        print("\n| Match removed by | Matches | Of which triaged | Median time it lasted |\n| --- | --- | --- | --- |")
        for reason in sorted({r["reason"] for r in removals}):
            rs = [r for r in removals if r["reason"] == reason]
            lasted = sorted(r["lasted"] for r in rs)[len(rs) // 2]
            print(f"| {reason} | {len(rs)} | {sum(r['triaged'] for r in rs)} | {lasted / 3600:.1f} hours |")
        print()
    print(f"A full re-match took {full_seconds:.2f} s, for {sum(cost.values())} range evaluations.\n")

    print("| Polling period | Incremental: polls with work | Incremental: range evaluations | Full re-match: runs | Full re-match: range evaluations | Mean delay to a change |")
    print("| --- | --- | --- | --- | --- | --- |")
    for name, period in PERIODS.items():
        ticks = list(range(int(start) - int(start) % period + period, int(end) + period, period))
        inc = busy = full_work = 0
        e = c = 0
        for tick in ticks:
            changed = {}
            while e < len(timeline) and timeline[e][0] <= tick:
                changed[timeline[e][1]] = timeline[e][2]
                e += 1
            while c + 1 < len(total_cost) and total_cost[c + 1][0] <= tick:
                c += 1
            inc += sum(changed.values())
            busy += bool(changed)
            full_work += total_cost[c][1]
        delay = sum((-(-w // period) * period) - w for w, _, _ in timeline) / len(timeline)
        print(f"| {name} | {busy} of {len(ticks)} | {inc:,} | {len(ticks)} | {full_work:,} | {delay / 60:.0f} minutes |")

    # The final matches and triage, as N-Quads for triage-status.rq.
    os.makedirs(out, exist_ok=True)
    g_m, g_t = ox.NamedNode("urn:security-ld:matches"), ox.NamedNode("urn:security-ld:triage")
    q = ox.Store()

    def lit(v, dt=None):
        return ox.Literal(v, datatype=ox.NamedNode(XSD + dt)) if dt else ox.Literal(v)

    def iri(purl, i):
        return ox.NamedNode("urn:security-ld:match:" + hashlib.sha256(f"{purl} {i}".encode()).hexdigest()[:24])

    for (purl, i), m in matches.items():
        node = iri(purl, i)
        q.add(ox.Quad(node, ox.NamedNode(SLD + "package"), lit(purl, "anyURI"), g_m))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "advisoryId"), lit(i), g_m))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "advisoryRevision"), lit(m["revision"]), g_m))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "rangeDigest"), lit(m["digest"]), g_m))
    for n, ((purl, i), t) in enumerate(sorted(triage.items())):
        node = ox.NamedNode(f"urn:security-ld:triage:{n}")
        q.add(ox.Quad(node, ox.NamedNode(SLD + "about"), iri(purl, i), g_t))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "package"), lit(purl, "anyURI"), g_t))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "advisoryId"), lit(i), g_t))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "status"), lit("under_investigation"), g_t))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "triagedAt"), lit(iso(t["at"]), "dateTime"), g_t))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "triagedRevision"), lit(t["revision"]), g_t))
        q.add(ox.Quad(node, ox.NamedNode(SLD + "triagedRangeDigest"), lit(t["digest"]), g_t))
    # Aliases, so a query can find a vulnerability triaged under one ID and matched under another.
    g_a = ox.NamedNode("urn:security-ld:aliases")
    for i, r in state.items():
        for alias in (r or {}).get("aliases", []):
            q.add(ox.Quad(ox.NamedNode(f"urn:security-ld:advisory:{i}"), ox.NamedNode(SLD + "alias"), ox.NamedNode(f"urn:security-ld:advisory:{alias}"), g_a))
    with open(os.path.join(out, "replay.nq"), "wb") as f:
        q.dump(f, ox.RdfFormat.N_QUADS)
    with open(os.path.join(out, "pins.json"), "w", encoding="utf-8") as f:
        json.dump(pins, f, indent=1)
    final = {f"{p.split('?')[0]} {i}" for p, i in matches}
    with open(os.path.join(out, "final-matches.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(final)) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
