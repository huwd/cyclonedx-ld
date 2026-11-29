# cyclonedx-ld

A linked-data vocabulary for [CycloneDX](https://cyclonedx.org/) 2.0: a JSON-LD context and an RDF vocabulary, so that CycloneDX documents can be loaded into a graph and joined with each other.

CycloneDX 2.0 describes bills of materials, vulnerabilities, threats, risks, controls and requirements, and its documents refer to each other through BOM-Link URNs.
It is defined only in JSON Schema, so a tool that wants to query across documents has to write its own mapping first.
This project provides that mapping once, so documents from many repositories and builds can go into one RDF store and be queried with SPARQL.

This is an independent project.
It is not part of CycloneDX, OWASP or Ecma International.

## Status

Experimental.
As of November 2026, CycloneDX 2.0 has not been released.
The vocabulary follows the schemas on the specification's [`2.0-dev` branch](https://github.com/CycloneDX/specification/tree/2.0-dev), pinned to a commit in `flake.lock`, and will change as that branch does.
[ADR 0001](docs/decisions/0001-why-this-project.md) explains why it tracks an unreleased version.

## What's here

| Path | What it holds |
| --- | --- |
| `flake.nix`, `flake.lock` | the pinned CycloneDX 2.0 schemas, and a development shell with the tools the checks use |
| `justfile` | the checks, and a recipe that prints the path of the pinned schemas |
| `docs/decisions/` | decision records: why the vocabulary is the way it is |
| `docs/product/` | what the vocabulary is for and what else exists, starting with [a survey of related standards and vocabularies](docs/product/landscape.md) |
| `docs/style-guide.md` | how to write documentation here |
| `LICENSES/`, `REUSE.toml` | the licence texts, and which licence covers each file |

The JSON-LD context, the vocabulary and its SHACL shapes will go in `context/`, `vocab/` and `shapes/`, with example documents in `examples/`.

## Use it

You need [Nix](https://nixos.org/download/) with flakes enabled.

```bash
nix develop     # a shell with just, the linters, rdflib and pySHACL
just check      # format, Markdown and licence checks
just schemas    # print the path of the pinned CycloneDX 2.0 schemas
```

To move to the latest commit on `2.0-dev`:

```bash
nix flake update cyclonedx-spec
```

## Licensing

The vocabulary and its documentation are licensed under [CC-BY-4.0](LICENSES/CC-BY-4.0.txt): the JSON-LD context, the vocabulary, the shapes, the examples and every Markdown file.
Code, such as the Nix files and any converters or tests, is licensed under [Apache-2.0](LICENSES/Apache-2.0.txt), the licence of the CycloneDX specification.
`REUSE.toml` records which licence covers each file, and `just licence-lint` checks it.
