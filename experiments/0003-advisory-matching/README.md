# Experiment 0003: matching SBOMs to advisories

[ADR 0004](../../docs/decisions/0004-match-sboms-to-advisories-through-a-separate-advisory-graph.md) proposes keeping vulnerability advisories in a graph of their own, with matches between package versions and advisories as a separate, derived graph.
It's proposed, not decided, and this experiment tests it against the alternatives on the criteria that record sets out.

The experiment runs in two passes:

1. **One snapshot**: is a matcher over the advisory graph correct, can a query explain each match, and how big is the advisory graph?
2. **A replay of advisory history**: freshness, work per update, and whether triage survives a revised advisory.

Both have run.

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

## Pass 2

OSV's API returns each advisory's current revision only, so pass 2 takes the history from the Git repositories of GitHub's reviewed advisories and PyPA's advisories.
It replays every change to an advisory that concerns a package in pass 1's SBOMs, in commit order, from 1 September 2026, when both histories in the clones begin, to the last such change, on 19 November: 80 days.
The SBOMs stay fixed.

During the replay:

- matches are kept up to date incrementally, re-evaluating only the advisory that changed
- each vulnerability is triaged once for each package, a day after its first match appears, as a person might, with the advisory revision and the ranges seen at the time
- the range evaluations each design would need are counted, for polling every 5 minutes, 15 minutes, hour and day

### Findings

- **Incremental matching stays correct.**
  At the end, the incremental matches equal a full re-match of the final state, and the 100 matches equal pass 1's from OSV's API, pair for pair.
- **More than half the changes affected a match.**
  1,264 advisories concern the SBOMs' packages, and 340 changes to them landed in the window.
  Many of the added matches are PYSEC copies of GHSA advisories, or placeholders, described below.

  | What a change did to the matches | Changes |
  | --- | --- |
  | added a match | 127 |
  | removed a match | 30 |
  | kept a match, but changed its ranges | 33 |
  | nothing | 150 |

- **Advisory IDs aren't stable when they're first published.**
  PyPA imports an advisory under a placeholder ID, such as `PYSEC-0000-CVE-2026-112902`, and replaces it with a real PYSEC ID in a later "Assign IDs" commit.
  28 of the 30 removed matches were placeholders, and the median one lasted 24 minutes.
  None was triaged, only because triage waited a day: a statement made sooner would have been left about an ID that no longer exists.
- **A query can tell which triage statements still hold.**
  Of 73 triage statements, `queries/triage-status.rq` finds:

  | What became of the triage statement | Statements |
  | --- | --- |
  | holds, advisory unchanged | 68 |
  | holds, advisory revised but its ranges unchanged | 1 |
  | holds, but the ranges changed: needs re-review | 3 |
  | match no longer holds: the triage is stale | 1 |

  For example, certifi's GHSA-6q48-6c7w-9gw2 first gave 2026.10.19 as the fixed version, and 6 days later 2026.10.18.
  certifi 2026.7.22 is still affected, but the advice on which version to upgrade to changed.
  The stale statement is about braces 3.0.3: GHSA-vfj7-8cjw-p6xm was triaged on 2 October and withdrawn on 23 October.
  This works because each match keeps its IRI across revisions, and records which revision and which ranges matched, so a triage statement can be compared with the current match.
- **Triage has to be about a vulnerability, not one advisory ID.**
  28 matches have no triage statement of their own, because they're PYSEC records for a vulnerability already triaged for that package under its GHSA ID, such as Pillow's 19 PYSEC duplicates.
  `queries/untriaged-aliases.rq` finds them through the advisories' aliases, so a triage statement can cover every ID of one vulnerability, but only if something follows the aliases.
- **Freshness depends on how often matching runs, not on the design.**
  Either design shows a change at its next run, on average half a period later: 2 minutes for a 5-minute period, 7 hours for a day.
- **Work differs hugely, but is small at this scale either way.**

  | Polling period | Incremental: runs with work | Incremental: range evaluations | Full re-match: runs | Full re-match: range evaluations |
  | --- | --- | --- | --- | --- |
  | 5 minutes | 140 of 22,924 | 437 | 22,924 | 49,712,346 |
  | 1 hour | 83 of 1,911 | 372 | 1,911 | 4,144,280 |
  | 1 day | 40 of 80 | 370 | 80 | 173,706 |

  A full re-match of these three apps took under a tenth of a second, so even every 5 minutes it would cost about half an hour of computing over 80 days.
  The difference grows with the number of SBOMs and packages, which this experiment didn't vary.

Not measured:

- how quickly OSV.dev, osv-scanner or grype show a change after it lands in these repositories
- the cost of fetching advisory data for each design
- SBOMs changing during the window

### What this suggests for ADR 0004

These are inputs for the decision, not the decision.

- The separate advisory graph, with matches that keep their IRI and record their revision and ranges, is what makes triage checkable after an advisory changes.
  A scheduled full re-match can keep the same properties, if it names and records matches the same way, so this argues for the match graph's design more than for incremental runs.
- Incremental matching gives the same results as a full re-match, for a fraction of the work, so it's safe to choose for scale, but this experiment's scale doesn't need it.
- How often to run is a separate choice, set by the delay that's acceptable, and is cheap at this scale.
- Triage should be stated about a vulnerability and a package, with aliases followed, and shouldn't be made about a placeholder ID.

The Nix case isn't tested: OSV has no Nix ecosystem, and returned nothing for `pkg:nix` purls.

## Run it

```bash
just experiment-0003          # pass 1
just experiment-0003-replay   # pass 2
```

Both need the network.
Pass 1 fetches the advisories, the apps' lockfiles and grype's database, so its results change as advisories do.
The OSV snapshot isn't committed: it holds records from several advisory databases, each under its own licence, which this repository's licence annotations don't yet cover.
`snapshot.json` in the output lists each advisory's revision, so a later run can tell what changed.

Pass 2 makes partial clones of both advisory repositories, about 200 MB, and replays them up to pinned commits, so its results don't change between runs.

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
| `replay.py` | replays advisory history against the SBOMs, and writes the final matches and triage |
| `queries/triage-status.rq` | what became of each triage statement |
| `queries/triage-changes.rq` | the triage statements a person would need to look at again |
| `queries/untriaged-aliases.rq` | matches covered only by a triage statement under an alias |
| `replay.sh` | runs pass 2 from start to finish |
