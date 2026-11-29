# 0003. Make SBOMs in each repository's CI at each stage, and re-match them centrally

- **Status:** Accepted
- **Decided by:** @huwd
- **Decided:** 2026-11-29
- **Recorded:** 2026-11-29
- **Discussion:** no issue; a design discussion with an AI coding agent on 2026-11-29, summarised here, following experiments [0001](../../experiments/0001-cyclonedx-and-spdx3/README.md) and [0002](../../experiments/0002-registered-ecosystems/README.md)

## Summary

A security graph needs SBOMs from every repository it covers, made at the points where they answer different questions: what a change declares, what a release ships, and what is running.
Each repository makes its own SBOMs in CI, at each of those stages, and publishes them with the run or the release.
A separate aggregator collects them, and re-matches them against new advisories more often than once a day, so a vulnerability published after a release still reaches the graph without anyone rebuilding anything.
CI jobs use whichever pinned source suits the tool: an action locked to a commit, a container image locked to a digest, or Nix.

## Context

[Experiment 0001](../../experiments/0001-cyclonedx-and-spdx3/README.md) and [experiment 0002](../../experiments/0002-registered-ecosystems/README.md) showed that SBOMs from cdxgen, Syft, Trivy and sbomnix can go into one RDF store and join on purls.
They also showed that tools disagree, especially on dependency edges, and that some of their statements are wrong.
So the graph needs to know which tool made each SBOM, from which commit, and at which stage.

On 29 November 2026:

- cdxgen took under a second on the lockfile of solid-oidc, an npm app with 358 packages.
- declarative_laptop's CI already ran sbomnix on the laptop's closure, and uploaded the SBOM as an artifact.
- solid-oidc's release workflow built its container image with `sbom: true`, so BuildKit attached an SPDX 2.3 SBOM to the image in the registry.
- learn_hanzi and houseprices had no SBOM step.
- The project had already chosen a static aggregator, with SPARQL in the browser and no running database.
- The CI in these repositories was read-only: workflows had no tokens that could write to another repository.

An SBOM stays true until the code or its build changes, but new advisories arrive all the time.
So making SBOMs and matching them against advisories happen on different schedules.

CycloneDX 2.0 records which lifecycle stage an SBOM describes, in `metadata.lifecycles`, and cdxgen writes it.
SPDX 3 does the same with its SBOM types, such as source, build, deployed and runtime.

## Options considered

### Each repository makes SBOMs at each stage, and an aggregator pulls them and re-matches them on a schedule (chosen)

Each repository makes SBOMs at these points:

| When | What it describes | Example tools | Question it answers |
| --- | --- | --- | --- |
| every push and pull request | the manifest and lockfile: what the code declares | cdxgen | what would this change add or remove? |
| build or release | the built artefact: what ships | Syft or Trivy on a container image; sbomnix on a Nix closure | what is in what's deployed? |
| deploy | what is running, and where | the release's SBOM, with a record of where it went | which environments are affected? |

The aggregator collects the latest SBOMs, runs the adaptors, joins in advisories and triage, and publishes the static graph.
It also re-matches the stored SBOMs against advisories on a schedule, without regenerating them.

This keeps each repository's CI read-only, because the aggregator pulls instead of being pushed to.
Each SBOM is made where its build happens, so it can describe the built artefact, not only the source.
The cost is a workflow change in every repository, and a delay between a new SBOM and the aggregator's next run.

### Make SBOMs only at release

Fewer runs, and every SBOM describes something that shipped.
It lost because it gives no view of what a pull request changes, which is the cheapest point to catch a new dependency.

### Let the aggregator make every SBOM itself, by checking out each repository

One workflow to maintain, and no change to the repositories.
It lost because the aggregator can only see source, not built artefacts or images, and it would need read access to every private repository.

### Let each repository push its SBOMs to the aggregator

The aggregator would see each SBOM as soon as it's made.
It lost because every repository would need a token that can write to the aggregator, which breaks read-only CI.

### Use only Nix to provide tools in CI

The same tool version locally and in CI, pinned by each repository's flake or devenv, with no action to pin.
It lost because not every repository will use Nix, and pinning an action to a commit, verified against its release tag, is cheap.
A tool's own action or container image is often the best-maintained way to run it in CI.

### Re-match once a day

A common default, and the fewest runs.
It lost because @huwd judged a day possibly too long between an advisory being published and the graph showing it.

## Decision

Each repository makes SBOMs in CI at every push and pull request, at build or release, and at deploy where it has one, as in the table above.
It publishes them with the workflow run or the release, with an attestation saying which workflow, commit and tool made them, where the platform supports one.
SBOM jobs have read-only permissions and no secrets.
They read lockfiles without installing dependencies, so that no install scripts run.

A separate aggregator pulls the latest SBOMs from each repository.
It re-matches them against advisories more often than once a day, and can also be run by hand.

CI jobs get their tools from whichever pinned source suits the tool:

- a GitHub Action locked to a full commit SHA, checked against the upstream release tag it claims
- a container image locked to a digest
- Nixpkgs, through the repository's own flake or devenv

## Consequences

- Each repository needs an SBOM job, and the release and deploy stages need one per kind of artefact.
  A pilot in solid-oidc, the smallest app in experiment 0002, would show how much work that is.
- The graph can record, for every SBOM, the stage, tool, commit and workflow, so a statement from a weaker tool can be weighed against a stronger one.
  The adaptors don't yet map CycloneDX lifecycles or SPDX 3 SBOM types.
- solid-oidc's existing SBOM is SPDX 2.3, which no adaptor reads yet.
  Either an SPDX 2.3 adaptor or a second image SBOM in CycloneDX would cover it.
- Action pins need checking whenever they change, as Dependabot proposes updates.
- An aggregator repository, with its own read-only workflow, is now needed.
- GitHub's scheduled workflows can run at most every 5 minutes, and can be delayed or skipped when GitHub is busy, so a frequency under an hour is best effort.

### Open questions

- How often the aggregator re-matches: more often than daily is decided, and the exact frequency waits until the aggregator exists.
- Whether a new SBOM should also start a run straight away, which would need a way for a repository to notify the aggregator without a write token.
- How the graph names a package as opposed to one build of it, which experiments 0001 and 0002 both found matters, and which needs a decision record of its own.
