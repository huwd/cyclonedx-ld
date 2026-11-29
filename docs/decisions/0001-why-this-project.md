# 0001. Publish a linked-data vocabulary for CycloneDX 2.0, tracking its development branch

- **Status:** Accepted; scope changed by [0002](0002-rename-to-security-ld-with-format-adaptors.md), which keeps this mapping as the first adaptor
- **Decided by:** @huwd
- **Decided:** 2026-11-29
- **Recorded:** 2026-11-29
- **Discussion:** no issue; a design discussion with an AI coding agent on 2026-11-29, summarised here, and review on [#1](https://github.com/huwd/cyclonedx-ld/pull/1).

## Summary

The aim is a security graph that can span multiple repositories and resources.
It joins generated bills of materials with vulnerability data, open and personal triage, and machine-readable threat assessments.
It aims to improve security observability across an estate, give a human, tool or AI agent richer intelligence for security analysis, save time separating risk from active threat, and reduce repeated triage across an estate.

CycloneDX 2.0 models all of those things, but only as JSON.
Enriching it with linked-data concepts, such as JSON-LD, RDF and Turtle, allows a richer graph that joins security concepts into a larger system of defence.

As of November 2026, CycloneDX 1.7 is the [latest release](https://github.com/CycloneDX/specification/tree/master#release-history).
2.0 is [announced for release this autumn](https://cyclonedx.org/news/cyclonedx-v2.0-coming-soon), and under [active development](https://github.com/CycloneDX/specification/tree/2.0-dev).
Given an imminent release, and the experimental nature of this repository, it follows 2.0 and accepts keeping up with a standard that changes before release.
It lives in its own public repository so other projects can reuse it.

## Context

By November 2026, the author had experimented with vulnerability triage in an RDF graph using OpenVEX's vocabulary, checked with SHACL and compiled into each scanner's format.
Some success had been found getting CI to produce CycloneDX 1.x SBOMs to pass to grype for vulnerability evaluation.
The general aim was to test how security issues could be represented in a richer graph of data, so that risk could be rapidly identified, triaged and understood in a way that scales across estates of repositories.

The [2.0 announcement](https://cyclonedx.org/news/cyclonedx-v2.0-coming-soon), on 5 August 2026, also expected Ecma ratification in December.
On 29 November 2026 there was no 2.0 release or tag, and its schemas were on the `2.0-dev` branch, split into 35 modules.
Those modules include `threat`, `risk`, `control`, `requirement`, `evidence`, `blueprint` and `vulnerability`, alongside components and dependencies.

The 2.0 schemas already describe a graph:

- every object can carry a `refId`, and other objects point at it, for example a control's `appliesTo` and `implementedBy`, or a risk's `relatedThreats`
- a BOM-Link, `urn:cdx:<serial>/<version>#<refId>`, names an element across documents, and is already a valid IRI
- the vulnerability analysis has states such as `false_positive` and `resolved_with_pedigree`, and an eight-level exploitability scale

The specification is JSON Schema only.
Neither the site, the `2.0-dev` branch nor CycloneDX's issue trackers mention JSON-LD, RDF or an ontology for CycloneDX itself.

### Prior art

A search on 29 November 2026 found no JSON-LD context for CycloneDX, and no vocabulary for any 2.0 module:

- The [Cybersecurity Ontology Network](https://github.com/tecnomod-um/CybersecurityOntologyNetwork), described in a FOIS 2024 paper, is an OWL 2 ontology "based on the CycloneDX specification", with separate software, vulnerability and NVD ontologies and SHACL shapes.
  It's a separate model, so CycloneDX documents need converting into it, and it covers 1.x components and vulnerabilities, not threats, risks or controls.
  It's licensed CC0-1.0, and was last changed in October 2025.
- A [University of Bologna thesis](https://amslaurea.unibo.it/id/eprint/37296/1/Thesis%20-%20final.pdf) from CERN internship work, also presented at [FOSDEM 2026](https://archive.fosdem.org/2026/schedule/event/R8XHVV-sbom-framework/), translated part of CycloneDX 1.4 into four classes: SBOM, Component, Hash and Tool.
  It notes that CycloneDX had no OWL ontology.

## Options considered

### A JSON-LD context and vocabulary for CycloneDX 2.0, in its own repository (chosen)

A JSON-LD context turns CycloneDX JSON into RDF without changing the document, so the documents tools already produce can be loaded as they are.
Starting from 2.0 covers threats, risks and controls, which the security graph needs and 1.x doesn't have.
A separate repository lets other projects use the vocabulary without depending on any one project's code.

The costs are that 2.0 is unreleased, and the context has to follow the schemas as they change.

### Keep the mapping inside the first project that uses it

Quicker to start, with no separate repository to maintain.
It lost because the vocabulary is meant to serve many repositories and resources, and a vocabulary inside one project's code is hard for others to find or depend on.

### Wait for the 2.0 release

The schemas would be stable, and the vocabulary would match a published version from the start.
It lost because the project is a test of an approach, and changes on `2.0-dev` are acceptable while that approach develops.
Release was expected within weeks, so the mapping can move to the release once there is one.

### Reuse the Cybersecurity Ontology Network

An existing OWL ontology for CycloneDX components and vulnerabilities.
It lost because it's a separate model, so every document needs converting, and it covers neither 2.0 nor threats, risks or controls.
Its CC0 licence means its vulnerability modelling can still be borrowed where it fits.

### SPDX 3.0

SPDX 3.0 is defined in RDF, with an OWL ontology and SHACL shapes, and its security profile covers VEX.
It lost because CycloneDX 2.0 models threats, risks, controls and requirements, and the SBOM experiments described in the context already produced CycloneDX.

## Decision

This repository publishes a JSON-LD context, an RDF vocabulary and SHACL shapes for CycloneDX 2.0.
It follows the schemas on the specification's `2.0-dev` branch, pinned to a commit by the `cyclonedx-spec` flake input, and moves to the 2.0 release once there is one.

The repository is public.
The vocabulary and its documentation are licensed CC-BY-4.0, and code is licensed Apache-2.0, the licence of the CycloneDX specification.
`REUSE.toml` records which licence covers each file.
The two licences were chosen over Apache-2.0 for everything, which would have meant one licence and matched the specification; the cost is two licences to track.

## Consequences

- Any tool that reads JSON-LD can load CycloneDX 2.0 documents as RDF, once the context covers the modules they use.
- Changes on `2.0-dev` can break the context.
  Moving the `cyclonedx-spec` pin is a deliberate step, and the change that moves it updates the context.
- The vocabulary isn't official.
  Once it's useful, it could be offered to CycloneDX through a discussion on the specification's repository.

### Open questions

These need decisions of their own before the first terms are published:

- the namespace IRI, such as a [w3id.org](https://w3id.org/) permanent identifier or a GitHub Pages address
- how BOM-Link URNs and `refId`s become IRIs, including in documents with no serial number
- how terms are named: following the JSON property names, or names chosen for RDF
