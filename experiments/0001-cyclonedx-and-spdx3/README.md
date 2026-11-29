# Experiment 0001: CycloneDX and SPDX 3 in one graph

[ADR 0002](../../docs/decisions/0002-rename-to-security-ld-with-format-adaptors.md) chose SPDX 3 as the base vocabulary, with one adaptor for each input format, and asked for a test before many terms are written.
This experiment is that test.
It loads SBOMs of the same software from three tools, in CycloneDX 1.4, 1.7 and 2.0 and in SPDX 3.0.1, into one RDF store, and checks how far they join on purls.

Results are from 29 November 2026, with the tools in this flake's pinned Nixpkgs.

## Findings

- **No Nixpkgs tool writes SPDX 3.0.1 for a Nix closure.**
  sbomnix 1.10.0 and Syft 1.57.2 write SPDX 2.3.
  `bom` 0.8.0 writes SPDX 3.0.1, but only from directories and images, so it can't see Nix packages.
  spdx-tools 0.8.5's `pyspdxtools3` writes a pre-release SPDX 3 namespace (`https://spdx.org/rdf/Core/`), not 3.0.1's.
  So `cdx_to_spdx3.py` converts sbomnix's CycloneDX to SPDX 3.0.1 using SPDX's own generated bindings, and its output passes SPDX's 3.0.1 SHACL shapes.
- **SPDX 3.0.1 needs no adaptor.**
  Its documents are JSON-LD, and load into Oxigraph as they are, once the remote context is swapped for the pinned local copy.
- **CycloneDX needs a context and a small preprocessing step.**
  A JSON-LD context can map keys to terms, but can't turn a bom-ref such as `/nix/store/…-glibc-2.44-57.drv` into a BOM-Link IRI, or move dependencies onto their components.
  `to_nquads.py` does both, then applies `cyclonedx-context.jsonld`.
- **Reusing SPDX 3 terms makes the same-tool join work with no alignment.**
  The CycloneDX context maps `purl`, `name` and `version` straight to SPDX 3's `packageUrl`, `name` and `packageVersion`.
  The two documents from sbomnix give their packages different IRIs, but agree on all 5 packages and all 4 dependency edges through purls alone.
- **Purls differ between tools, so exact matching fails across tools.**
  sbomnix writes `pkg:nix/glibc@2.44-57`, and Syft writes `pkg:nix/glibc@2.44-57?outputhash=r3hv…`.
  After `normalise-purls.ru` removes qualifiers, all three closure documents join on all 5 packages.
  Normalising is a graph-level step that doesn't depend on any format, and it writes to its own graph so a derived match is never mistaken for something a tool said.
  But removing qualifiers also loses information, such as which output of a package was used.
- **Only sbomnix records dependencies.**
  Syft's Nix cataloger finds packages but no relationships.
- **cdxgen writes real CycloneDX 2.0, but for flake inputs, not a closure.**
  Its document is valid against the `2.0-dev` schemas this repository pins.
  It has 2.0's new shape: components under `inventories`, `refId` instead of `bom-ref`, purls as identifiers claimed by a named party, and evidence of how each identity was found.
  Its purls are `pkg:generic/nixpkgs@78cc855`, so nothing joins them to packages in a closure, and its root, a flake, has no purl, so its dependency edges can't join either.
- **Oxigraph stores `xsd:dateTimeStamp` as `xsd:dateTime`.**
  SPDX's shapes require `dateTimeStamp`, so SHACL validation has to run on a document before it goes into Oxigraph, not on the store's contents.
- **Most CycloneDX content is still in the placeholder namespace.**
  `unaligned-terms.rq` lists 16 placeholder predicates in the sbomnix document, and over 50 in cdxgen's 2.0 document, such as CPEs, Nix properties, identifier parties and evidence.
  These are what alignments to SPDX 3, or this project's own terms, would have to cover.

## What this suggests

These are inputs for decision records, not decisions.

- Keep SPDX 3 as the base vocabulary: reusing its terms in the CycloneDX context made joins work without writing any alignment.
- Treat package identity as the project's own problem.
  A normalised purl is a start, but 2.0's party-claimed identifiers and evidence suggest a better model: record each tool's claim, and derive matches with their provenance.
- The namespace and BOM-Link questions in ADR 0002 are now concrete: the adaptor already mints `urn:cdx:` IRIs, and the SPDX converter mints placeholder `urn:spdx-experiment:` IRIs.
- cdxgen is the closest to what the graph needs, but would need closure support for Nix.
  sbomnix stays the source for closures until then.

## Run it

```bash
just experiment-0001             # on the committed hello fixtures
just experiment-0001-fixtures    # regenerate the fixtures
```

To run it on another closure and flake, give a store path, a short name and the flake's folder.
This makes the three SBOMs in a temporary folder, then runs the experiment on them:

```bash
just experiment-0001-on ~/.config/nixos-config/result laptop ~/.config/nixos-config
```

To run it on SBOMs you already have, give an sbomnix CycloneDX file, then a Syft one and a cdxgen one:

```bash
just experiment-0001 SBOMNIX.cdx.json SYFT.cdx.json CDXGEN.cdx.json
```

`just experiment-0001` prints the full results as Markdown tables.

## What's here

| File | What it does |
| --- | --- |
| `make-fixtures.sh` | runs sbomnix and Syft on a closure, and cdxgen on a flake's `flake.lock`: by default the closure of `nixpkgs#hello` and this repository's flake |
| `fixtures/` | the SBOMs those tools wrote |
| `cdx_to_spdx3.py` | converts CycloneDX to SPDX 3.0.1 with SPDX's bindings, carrying over packages, purls, CPEs and dependencies |
| `cyclonedx-context.jsonld` | the CycloneDX adaptor's JSON-LD context: SPDX 3 terms where they fit, and a placeholder namespace, `https://security-ld.invalid/cyclonedx#`, for everything else |
| `to_nquads.py` | the CycloneDX adaptor's preprocessing, and the loader for both formats; each document goes into its own named graph |
| `queries/` | the SPARQL update that normalises purls, and the queries behind the findings |
| `compare.py` | checks the SPDX 3 document against SPDX's SHACL shapes, loads every document into one store, and runs the queries |
| `run.sh` | runs the steps in order |

The `.invalid` namespaces are placeholders, chosen so that they can't clash with real terms.
They will be replaced once the namespace is decided.
