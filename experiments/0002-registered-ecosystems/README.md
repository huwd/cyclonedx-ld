# Experiment 0002: npm, RubyGems and PyPI in one graph

[Experiment 0001](../0001-cyclonedx-and-spdx3/README.md) loaded SBOMs of Nix closures into one RDF store, and found that most of what went wrong came from Nix: `nix` isn't a registered purl type, and tools guess names and versions from store paths.
This experiment repeats it for three ecosystems whose purl types are registered, to separate what the graph does from what Nix does.

It ran on 29 November 2026, with the tools in this flake's pinned Nixpkgs, on one public app for each ecosystem:

| Ecosystem | App | Lockfile | Packages |
| --- | --- | --- | --- |
| npm | [solid-oidc](https://github.com/huwd/solid-oidc/tree/51a829c2bbff53354c233aa017a6c624e91f62ba), a Koa OpenID provider | `pnpm-lock.yaml` | 358 |
| RubyGems | [learn_hanzi](https://github.com/huwd/learn_hanzi/tree/37e2151b61f8afa371983af2672009b18688dec6), a Rails 8.1 app | `Gemfile.lock` | 202 to 245 |
| PyPI | [houseprices](https://github.com/huwd/houseprices/tree/b2d79ee59e276ab592624a7f14ff23b7dfb0841c), a data pipeline | `uv.lock` | 135 |

Each app's lockfile was scanned by cdxgen 13.7.0, writing CycloneDX 2.0; Syft 1.57.2, writing CycloneDX 1.7; and Trivy 0.76.2, writing CycloneDX 1.7.
cdxgen's SBOM was also converted to SPDX 3.0.1, which passed SPDX's shapes for all three apps.
The steps are experiment 0001's, reused unchanged.

## Findings

- **With registered purl types, tools agree on exact purls.**
  For houseprices, all three tools and the SPDX copy name the same 135 packages with the same exact purls.
  For solid-oidc, they agree on 357 packages, with no disagreements.
  No normalising was needed for either, unlike every Nix comparison in experiment 0001.
- **A canonical purl survives the different ways tools write it.**
  npm scopes are written `%40babel` in a canonical purl.
  cdxgen uses `pkg:npm/@babel/…` in its `refId`, but claims the canonical `pkg:npm/%40babel/…` as the package's identity, and the adaptor uses the claimed identity, so the join works.
- **Ruby platform gems are where tools disagree.**
  `Gemfile.lock` lists a gem such as nokogiri once for each platform it has a native build for.
  cdxgen writes each one as `pkg:gem/nokogiri@1.19.7?platform=x86_64-linux-gnu`, which is how the purl specification represents a platform.
  Syft puts the platform into the version, `pkg:gem/nokogiri@1.19.7-x86_64-linux-gnu`, so its 44 platform variants match nothing.
  Trivy lists each gem once, without a platform.
  So 192 of learn_hanzi's 197 shared gems match exactly, and the other 5 match only once qualifiers are removed.
  This is the same problem as Nix builds in experiment 0001, smaller: one package, several builds.
- **Tools differ on what they include as well as how they name it.**
  - Syft adds the package manager: pnpm 12.18.0 and its 14 platform binaries, from `packageManager` in `package.json`.
  - Only cdxgen gives the app itself a purl, such as `pkg:npm/solid-oidc@0.1.0`; Syft and Trivy name it after the folder they scanned.
  - Trivy leaves out npm development dependencies unless given `--include-dev-deps`, which these fixtures use; without it, it found 44 of solid-oidc's 358 packages.
- **Dependency edges are where tools disagree most, and some are wrong.**
  - For solid-oidc, 580 edges are stated by all three tools.
    cdxgen's 12 extra edges all come from the app itself, which only it names.
    Syft adds 42 that point at the wrong version where two versions of a package are installed: the lockfile says `@babel/core@8.0.10` depends on `@babel/generator` 8.0.10, but Syft also links it to 8.1.2.
    Trivy adds 44 to optional platform dependencies, such as `@biomejs/biome` to `@biomejs/cli-darwin-arm64`, which the others list as packages but not as dependencies.
  - For learn_hanzi, Syft states no dependencies at all, as it didn't for Nix.
    cdxgen and Trivy share 373 edges.
    cdxgen has 212 more: 49 from the app itself, 162 from gems to `pkg:generic/ruby`, the Ruby runtime each gem requires, and 1 from nokogiri to mini_portile2, which its source build needs.
  - For houseprices, 232 edges are shared.
    cdxgen leaves out the app's edges to its development group, such as `jupyter` and `mypy`, which Syft and Trivy include.
- **cdxgen is the strongest single source for these ecosystems.**
  It writes CycloneDX 2.0 that the adaptor and the SPDX converter both read, uses the purl specification's form for platforms, and names the app.
  Every edge only it states was checked, and has an explanation.
  Its gaps are edges to optional and development dependencies.

## What this suggests

These are inputs for decision records, not decisions.

- Purls work as the package identity where the type is registered.
  The graph can join on exact purls by default, and treat normalising as a fallback that records what it merged, as `normalise-purls.ru` does.
- Platform and build variants need the same treatment in every ecosystem: Ruby's platforms here, Nix's derivations in experiment 0001.
  A package identity without qualifiers, plus a build identity with them, covers both.
- Dependency edges need provenance.
  Tools disagree on them, and some are wrong, so an edge should record which tool stated it, as named graphs already do, before the graph uses edges for reachability or impact.
- Scope matters, and tools default differently: an edge to a development dependency or an optional platform package means something different from one to a runtime dependency.
  CycloneDX's `scope` and SPDX 3's lifecycle-scoped relationships could carry this; neither adaptor maps it yet.
- Prefer cdxgen for npm, RubyGems and PyPI, and sbomnix for Nix closures.

## Run it

```bash
just experiment-0002             # on the committed fixtures
just experiment-0002-fixtures    # regenerate them from the pinned app commits
```

`just experiment-0002` prints the summary tables for each app, and the packages whose exact purls disagree.

## What's here

| File | What it does |
| --- | --- |
| `make-fixtures.sh` | fetches each app from GitHub at a pinned commit, and runs cdxgen, Syft and Trivy on its manifest and lockfile |
| `fixtures/` | the SBOMs those tools wrote, three for each app |

The steps, queries and adaptor are experiment 0001's, in [`../0001-cyclonedx-and-spdx3/`](../0001-cyclonedx-and-spdx3/README.md).
`cdx_to_spdx3.py` there now reads CycloneDX 2.0 as well as 1.x, so cdxgen's SBOM can be the one converted to SPDX 3.0.1.
