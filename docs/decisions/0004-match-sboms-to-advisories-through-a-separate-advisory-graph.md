# 0004. Match SBOMs to advisories through a separate advisory graph

- **Status:** Proposed
- **Decided by:** not yet decided
- **Decided:** not yet decided
- **Recorded:** 2026-11-29
- **Discussion:** no issue; a design discussion with an AI coding agent on 2026-11-29, summarised here

## Summary

[ADR 0003](0003-make-sboms-in-each-repositorys-ci-at-each-stage.md) has each repository make SBOMs, and an aggregator collect them.
This record proposes how they're then matched against vulnerability advisories.

The leading option keeps advisories in a graph of their own, updated continuously and independently of any repository.
Matches between a package version and an advisory are a separate, derived graph, recomputed only for what changed whenever an advisory or an SBOM changes.
@huwd favours this option, but wants it tested against the alternatives before deciding.
Experiment 0003, described below, is the test.

## Context

An SBOM stays true until its code, build or tool changes, but advisories are published, revised and withdrawn all the time.
So matching has to happen far more often than SBOMs are made.

On 29 November 2026, OSV had 5 advisories for `pkg:npm/koa`.
Every one gave its affected versions as SemVer ranges, such as "introduced 2.0.0, fixed 2.15.4", and none listed the affected versions one by one.
SPARQL can't compare SemVer, RubyGems, PEP 440 or Debian versions, so a join between an SBOM and these advisories needs a step that evaluates ranges, outside the query.
OSV had no records for `pkg:nix/glibc`, because it has no Nix ecosystem.

The graph keeps each SBOM in its own named graph, which [experiment 0001](../../experiments/0001-cyclonedx-and-spdx3/README.md) and [experiment 0002](../../experiments/0002-registered-ecosystems/README.md) found works, and which lets other kinds of statement sit in graphs of their own.

## Options considered

### A separate advisory graph, and derived matches recomputed when either side changes (leading)

Four kinds of graph:

| Graph | What it holds | Updated |
| --- | --- | --- |
| advisories | OSV records as RDF, keyed by package (a purl without a version), with their affected ranges | continuously, by its own job, independent of any repository |
| inventory | the SBOMs, one named graph for each repository, commit and stage | when a repository publishes a new SBOM |
| matches | statements that a package version is affected by an advisory, saying which matcher made them, when, and from which revision of the advisory | when either side changes: a new or revised advisory is checked against the packages in the inventory, and a new SBOM against the advisories for its packages |
| triage | statements about an advisory and a package, or one build | when someone triages |

A query joins inventory, matches and triage.
The matcher can evaluate ranges itself, or ask OSV's batch query API, which takes a purl with a version and evaluates ranges.

Only the work that changed is redone, and the advisory graph could be shared, since it doesn't depend on anyone's repositories.
A browser would load only the advisories for packages in the inventory, not all of OSV.
The cost is a matcher to write and keep correct, and two jobs to run instead of one.

### Re-match every stored SBOM on a schedule

The aggregator re-evaluates every SBOM against every relevant advisory on a timer, such as hourly.
It's the simplest to build, and every run starts from a clean state.
It redoes work that hasn't changed, a new advisory waits for the next run, and the matches have no record of which advisory revision produced them unless one is added.

### Load an existing scanner's findings as the matches

Run osv-scanner or grype on each SBOM, and load the findings as the matches graph.
The scanner already evaluates ranges for each ecosystem, and is maintained by others.
The matches then depend on that scanner's own database and when it refreshes, a new advisory still means re-scanning every SBOM, and different scanners, such as grype and vulnix, use different advisory data and can disagree.

### Join at query time, with no stored matches

Store advisories and SBOMs, and let each query do the matching.
There's nothing derived to keep up to date.
It only works where an advisory lists every affected version, which OSV's npm advisories for koa didn't, so it can't be the only mechanism.

## How the options will be compared

Experiment 0003 will run the first three options on the SBOMs from experiment 0002, and on the laptop's, and compare them on:

- **correctness**: whether each produces the same matches, measured against osv-scanner and grype as references, with every disagreement explained
- **freshness**: replaying the revisions OSV records for these packages over a past window, how long each option takes to show a new, revised or withdrawn advisory
- **work**: how many version ranges each option evaluates per update, and how long it takes
- **stability**: whether a triage statement still attaches to the right match after an advisory is revised or a match is recomputed
- **explanation**: whether a query can say why a version matched: which advisory revision, which range, which SBOM and which matcher
- **size**: how much of the advisory graph a browser has to load for these SBOMs

The fourth option is checked only for how many advisories list their versions one by one, since that's what it depends on.

## Decision

Not yet decided.
The decision follows experiment 0003.

## Consequences

Whichever option is chosen:

- Matching is separate from making SBOMs, so [ADR 0003](0003-make-sboms-in-each-repositorys-ci-at-each-stage.md) holds either way.
- OSV doesn't cover Nix, so Nix closures need another source of advisories, such as the NVD data vulnix uses in declarative_laptop.
- Matches are derived statements, and belong in their own graph with provenance, so they're never mistaken for what a tool or advisory said.

### Open questions

- How often the advisory graph updates: @huwd suggested more often than once a day, and the exact frequency waits until a job exists.
  GitHub's scheduled workflows run at most every 5 minutes, and can be delayed or skipped when GitHub is busy.
- Whether the advisory graph should be built here or taken from elsewhere.
