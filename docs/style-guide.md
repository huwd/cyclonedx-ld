# Style guide

How to write documentation in this repository.
It applies to every Markdown file: the README, `docs/`, decision records and pull request descriptions.

## Base standard

Follow the [GOV.UK style guide](https://www.gov.uk/guidance/style-guide) and its advice on [writing for GOV.UK](https://www.gov.uk/guidance/content-design/writing-for-gov-uk).

This isn't a government project.
The GOV.UK guide is used because it's one of the most thoroughly tested public guides to clear writing in British English: thousands of hours of work by content designers and technical writers, published openly, and tested with real readers.
Its advice suits technical documentation, where readers arrive with a task and want the answer quickly.

In short:

- use plain English: short sentences, common words, the point first
- write to the reader as "you"
- use sentence case for headings
- use descriptive link text, never "click here"

This page only records where this repository adds to or differs from that standard.

## Spelling

Use British English with `-ise` endings: organise, realise, colour, behaviour, licence (noun), license (verb).

## Terminology

Write these names exactly as shown in prose.
Inside code, use whatever the command or file needs.

| Write | Not | Notes |
| --- | --- | --- |
| security-ld | `Security-LD`, `SecurityLD` | the project's name, always in lower case |
| CycloneDX | `Cyclonedx`, `CDX` | `cdx` is fine as a prefix in code |
| SPDX 3 | `SPDX3`, `SPDXv3` | name the minor version, such as SPDX 3.0.1 or 3.1, when it matters |
| CycloneDX 2.0 | `CDX2`, `v2` | name the branch, `2.0-dev`, when it matters that it's unreleased |
| BOM-Link | `bom link`, `bomlink` | the `urn:cdx:` identifiers that CycloneDX defines |
| JSON-LD, RDF, SPARQL, SHACL, OWL | lower case | |
| IRI | `URI`, `URL` | for RDF identifiers; use URL for a web page |
| vocabulary | `ontology` | for the terms this project publishes; "ontology" is fine when comparing with other projects |
| adaptor | `adapter`, `connector` | the part that brings one input format into the graph |
| GitHub | `Github`, `github` | |
| Nix | `nix` | the language and package manager; `nix build` in code |
| Nixpkgs | `nixpkgs` | the package collection; `nixpkgs` when it means the flake input |

### Nix concepts

The repository uses a Nix flake for its tools and to pin the CycloneDX schemas.

| Term | Meaning |
| --- | --- |
| flake | the repository's `flake.nix` and everything it describes |
| flake input | a dependency declared in `flake.nix` `inputs`, such as `nixpkgs` or `cyclonedx-spec` |
| `flake.lock` | the committed file pinning every flake input to an exact revision |

## Markdown

- Give every fenced code block a language: `bash` for commands, `nix` for Nix, `turtle` for Turtle, `json` for JSON and JSON-LD, `sparql` for queries, and `text` for diagrams, trees and output.
- Wrap bare URLs in `<...>` or give them link text.
- Write each prose sentence on its own source line, to keep wording changes easy to review in diffs.
  Separate paragraphs with a blank line.
  Use editor soft wrapping for long sentences; don't insert line breaks to meet a fixed width.
- Don't align table pipes; alignment is optional and only makes diffs noisier.
- Repeat a heading only under different parents.

## Decision records

Record significant decisions in [`docs/decisions/`](decisions/README.md).
Its README covers when to write one and how, and includes a template.

## Checking your work

```bash
just docs-lint    # Markdown structure; part of `just check`
```

`just docs-lint` must pass.
Its rules live in `.markdownlint-cli2.jsonc`.
The repository has no spelling or prose checker yet, so check British spelling by eye.
