# security-ld

A linked-data vocabulary, and adaptors for existing formats, for building a security graph: bills of materials, vulnerabilities, triage, threats, controls and the evidence that controls work.

Security information arrives in many formats, such as CycloneDX, SPDX, OpenVEX and OSCAL, and most of them are JSON documents that don't link to each other.
This project brings them into RDF with shared terms, so documents from many repositories, builds and deployments can go into one store, join on shared identifiers such as purls and CVE IRIs, and be queried with SPARQL.

It has two parts:

- **adaptors**, one for each input format, which turn its documents into RDF: CycloneDX 2.0 comes first, as a JSON-LD context with alignments to SPDX 3
- **a small vocabulary** for what no standard covers, such as triage that carries across repositories, or the date an accepted risk expires

[SPDX 3](https://spdx.dev/) is already RDF, so its classes are the base vocabulary wherever they fit.
[ADR 0002](docs/decisions/0002-rename-to-security-ld-with-format-adaptors.md) explains why.

This is an independent project.
It is not part of CycloneDX, SPDX, OWASP, the Linux Foundation or Ecma International.
It is also unrelated to the W3C Credentials Community Group's [Security Vocabulary](https://w3id.org/security), which describes cryptographic proofs.

## Status

Experimental, with no terms published yet.
The CycloneDX adaptor follows the schemas on the specification's [`2.0-dev` branch](https://github.com/CycloneDX/specification/tree/2.0-dev), pinned to a commit in `flake.lock`, and will change as that branch does.
As of November 2026, CycloneDX 2.0 has not been released.
[ADR 0001](docs/decisions/0001-why-this-project.md) explains why the adaptor tracks an unreleased version.

## What's here

| Path | What it holds |
| --- | --- |
| `flake.nix`, `flake.lock` | the pinned CycloneDX 2.0 schemas and SPDX 3.0.1 context and shapes, and a development shell with the tools the checks and experiments use |
| `justfile` | the checks, a recipe that prints the path of the pinned schemas, and recipes that run the experiments |
| `experiments/` | experiments that test a design choice before it's made, starting with [CycloneDX and SPDX 3 in one graph](experiments/0001-cyclonedx-and-spdx3/README.md), for Nix closures, [npm, RubyGems and PyPI in one graph](experiments/0002-registered-ecosystems/README.md), [matching SBOMs to advisories](experiments/0003-advisory-matching/README.md), and [a CBOM of an AWS account](experiments/0004-cryptamap-mock/README.md) |
| `docs/decisions/` | decision records: why the vocabulary and adaptors are the way they are |
| `docs/product/` | what the project is for and what else exists, starting with [a survey of related standards and vocabularies](docs/product/landscape.md) |
| `docs/style-guide.md` | how to write documentation here |
| `LICENSES/`, `REUSE.toml` | the licence texts, and which licence covers each file |

The vocabulary and its SHACL shapes will go in `vocab/` and `shapes/`, each adaptor in its own folder under `adaptors/`, such as `adaptors/cyclonedx/`, and example documents in `examples/`.

## Use it

You need [Nix](https://nixos.org/download/) with flakes enabled.

```bash
nix develop     # a shell with just, the linters, rdflib and pySHACL
just check      # format, Markdown and licence checks
just schemas    # print the path of the pinned CycloneDX 2.0 schemas
```

To move the CycloneDX adaptor to the latest commit on `2.0-dev`:

```bash
nix flake update cyclonedx-spec
```

## Licensing

The vocabulary and its documentation are licensed under [CC-BY-4.0](LICENSES/CC-BY-4.0.txt): every Turtle and JSON-LD file, such as the vocabulary, shapes and JSON-LD contexts, the examples, and every Markdown file.
Code, such as the Nix files and any converters or tests, is licensed under [Apache-2.0](LICENSES/Apache-2.0.txt), the licence of the CycloneDX specification.
`REUSE.toml` records which licence covers each file, and `just licence-lint` checks it.
