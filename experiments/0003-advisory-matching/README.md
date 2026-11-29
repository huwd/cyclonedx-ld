# Experiment 0003: matching SBOMs to advisories

[ADR 0004](../../docs/decisions/0004-match-sboms-to-advisories-through-a-separate-advisory-graph.md) proposes keeping vulnerability advisories in a graph of their own, with matches between package versions and advisories as a separate, derived graph.
It's proposed, not decided, and this experiment tests it against the alternatives on the criteria that record sets out.

The experiment runs in two passes:

1. **One snapshot**: is a matcher over the advisory graph correct, can a query explain each match, and how big is the advisory graph?
2. **A replay of advisory history**: freshness, work per update, and whether triage survives a revised advisory.

Only the first pass has run.

## Pass 1

It ran on 29 November 2026, on experiment 0002's cdxgen SBOMs of three apps: solid-oidc (npm), learn_hanzi (RubyGems) and houseprices (PyPI).
The steps were:

1. Load each SBOM into its own named graph, with experiment 0001's adaptor.
2. Fetch every OSV advisory for any package in those SBOMs, at any version: 1,187 advisories for 681 packages.
3. Convert them to RDF, one named graph for each advisory revision: the advisory graph.
4. Match the SBOMs' 736 package versions against the advisory graph, writing a matches graph.
5. Run osv-scanner 2.7.0 and grype 0.122.1, with that day's database, on the same lockfiles, and compare.

The matcher reads the advisory graph with SPARQL, and evaluates each range in Python, using univers for each ecosystem's version ordering.
SPARQL can't compare versions, so a query alone couldn't do this step.

### Findings

- **The matcher agrees exactly with osv-scanner and grype.**

  | App | Vulnerabilities found by all three | Found by only one or two |
  | --- | --- | --- |
  | solid-oidc | 7 | 0 |
  | learn_hanzi | 0 | 0 |
  | houseprices | 65 | 0 |

  Vulnerabilities are compared as groups of aliases, because one can have a GHSA, a PYSEC and a CVE ID: the matcher's 100 matches are 72 vulnerabilities.
  Removing one match from the matcher's output makes the comparison report it, so agreement isn't an artefact of the comparison.
  Agreement on these apps doesn't prove the matcher right in general: no SBOM here has a pre-release version, a platform gem with an advisory, or a withdrawn advisory.
- **npm advisories give ranges, and most others list versions too.**
  Of the affected-package entries in the snapshot, 660 of 660 for PyPI and 834 of 840 for RubyGems list every affected version, but only 12 of 286 for npm do.
  All 7 of solid-oidc's matches came from SemVer ranges alone.
  So a join at query time, using version lists, would find every PyPI match here and none of the npm ones: it can't be the only mechanism, as ADR 0004 expected.
- **A match can be about a package version, not an SBOM.**
  A match names a purl and an advisory, and joins to every SBOM that names that purl.
  So one match serves every repository and stage that uses that version, and a new SBOM needs matching only for purls not seen before.
- **One query explains every match.**
  `queries/explain-matches.rq` returns, for each package in each SBOM, the advisory revision, whether a version list or a range matched, that range's bounds, and the matcher.
  For example, `pkg:npm/qs@6.15.1` in solid-oidc matches GHSA-4mjr-xmp4-gh2g, revision 2026-09-10, by the SemVer range from 2.2.5 to 6.16.0.
- **Version lists are most of the advisory graph.**
  The advisory graph is 125,691 quads, 25 MB as N-Quads, from 6 MB of OSV JSON.
  72% of those quads are explicit affected versions.
  The 98 advisories that matched are 9,021 quads, and the matches themselves 800.
  A browser needs the matched advisories, not all of them, so the graph it loads stays small.
- **Most advisories for a package don't affect the version in use.**
  98 of the 1,187 advisories matched.
  Matching is cheap: 2,363 range evaluations took under a second.
- **One package can dominate.**
  62 of the 100 matches are for Pillow 12.3.0 in houseprices: 59 Pillow advisories were published in October 2026, all fixed in 13.0.0.
  A view grouped by package and fixed version would show one upgrade, not 62 findings.

### What this suggests

These are inputs for ADR 0004, not decisions.

- A matcher over the advisory graph can be as correct as existing scanners, at least for these ecosystems, and records why each match was made, in the same graph as the SBOMs and triage.
- Matches keyed by purl and advisory let one match be shared across SBOMs, which is what makes incremental matching cheap.
- The advisory graph should publish only what matched, or split version lists out, to keep what a browser loads small.

## Pass 2, still to do

OSV's API returns each advisory's current revision only.
A replay needs the history, which GitHub's and PyPA's advisory databases keep as Git repositories.
Pass 2 will replay those, with triage statements attached to matches, to measure freshness, work per update and stability.

The Nix case isn't tested: OSV has no Nix ecosystem, and returned nothing for `pkg:nix` purls.

## Run it

```bash
just experiment-0003
```

It needs the network, because it fetches the advisories, the apps' lockfiles and grype's database, so its results change as advisories do.
The OSV snapshot isn't committed: it holds records from several advisory databases, each under its own licence, which this repository's licence annotations don't yet cover.
`snapshot.json` in the output lists each advisory's revision, so a later run can tell what changed.

## What's here

| File | What it does |
| --- | --- |
| `fetch_osv.py` | fetches the OSV advisories for the packages in some SBOMs, and indexes them |
| `osv_to_rdf.py` | converts OSV records to N-Quads, one named graph for each advisory revision |
| `match.py` | matches the SBOMs' packages against the advisory graph, and writes the matches graph |
| `compare_matches.py` | compares the matches with osv-scanner's and grype's, grouping advisory aliases |
| `query.py` | runs a SPARQL query over N-Quads files, and prints a Markdown table |
| `queries/explain-matches.rq` | why each package in each SBOM matched |
| `run.sh` | runs pass 1 from start to finish |
