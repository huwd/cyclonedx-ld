# 0002. Rename to security-ld, and treat CycloneDX as one adaptor aligned to SPDX 3

- **Status:** Accepted
- **Decided by:** @huwd
- **Decided:** 2026-11-29
- **Recorded:** 2026-11-29
- **Discussion:** no issue; a design discussion with an AI coding agent on 2026-11-29, summarised here.
- **Changes:** the scope of [0001](0001-why-this-project.md); its decision to map CycloneDX 2.0 stands, as the first adaptor

## Summary

[0001](0001-why-this-project.md) set this repository up as a linked-data vocabulary for CycloneDX 2.0, under the name `cyclonedx-ld`.
SPDX 3 covers much of the same ground, is already linked data, and plans threat and control profiles of its own, so a security graph shaped around CycloneDX would treat SPDX documents as second class.

The repository is renamed `security-ld`.
It holds a small vocabulary of its own for what no standard covers, and one adaptor for each input format.
SPDX 3 classes are the base vocabulary wherever they fit, because they are already RDF and on a standards track.
CycloneDX is the first adaptor: a JSON-LD context, and alignments from its terms to SPDX 3 and the shared vocabulary.

## Context

A security graph joins documents from many sources: bills of materials, vulnerability reports, triage, threat models, controls and evidence.
They join through shared identifiers more than through any one format: purls for packages, and IRIs for CVE, CWE, ATT&CK and D3FEND entries.
A CycloneDX document and an SPDX document about the same package meet at the same purl.

On 29 November 2026:

- CycloneDX 2.0 had threat, risk, control, requirement, data and behaviour modules on its unreleased [`2.0-dev` branch](https://github.com/CycloneDX/specification/tree/2.0-dev), defined only in JSON Schema.
- [SPDX 3.0](https://spdx.dev/) was defined as an OWL ontology with SHACL shapes and serialised as JSON-LD, so SPDX 3 documents are RDF without a mapping.
  Its security profile covers VEX, CVSS, EPSS, KEV and SSVC.
- [SPDX 3.1-RC1](https://spdx.dev/spdx-3-1-ontology-and-schema-available-for-review/), released in January 2026, added Safety, Service, Hardware, Supply chain and Operations profiles.
  The [FOSDEM 2026 presentation](https://spdxai.github.io/assets/20260201-spdx31-fosdem.pdf) of 3.1 lists "MITRE ATT&CK + D3FEND integration, with Threat and Controls Profile" on the roadmap to RC2, with a weekly working group on threats and controls.
  No release date for RC2 was given.
- Fewer tools produced SPDX 3 than CycloneDX: the Yocto Project and protobom did, and sbomnix, used in the first experiments, produced SPDX 2.

The [survey of related standards](../product/landscape.md) found no published alignment between CycloneDX and SPDX 3 in RDF.

## Options considered

### Format adaptors, with SPDX 3 as the base vocabulary (chosen)

Each input format gets an adaptor that turns its documents into RDF using shared terms.
SPDX 3 documents need little more than loading, because they are RDF already.
CycloneDX needs a JSON-LD context, plus alignments such as mapping a CycloneDX component to an SPDX 3 package.
This repository defines terms only where neither standard has one, such as triage that carries across repositories, or an expiry date on an accepted risk.

The graph then doesn't favour one format, and an alignment between CycloneDX and SPDX 3 would be useful beyond this project.
The cost is a second standard to follow, and SPDX 3's threat and control work isn't published yet, so CycloneDX 2.0's modules may need terms of their own until it is.

### Keep the vocabulary centred on CycloneDX

The scope [0001](0001-why-this-project.md) set: one standard, one mapping.
It lost because the graph would take CycloneDX's shape, and documents in SPDX, such as those from embedded builds with the Yocto Project, would need translating into it.

### Switch to SPDX 3 entirely

SPDX 3 is linked data already, so most of the mapping work disappears.
It lost because its threat and control profile is only on a roadmap, while CycloneDX 2.0's modules exist, and most tools still produce CycloneDX.

## Decision

The repository is named `security-ld`.
It publishes:

- a small vocabulary and SHACL shapes for what neither CycloneDX nor SPDX covers
- an adaptor for each input format, starting with CycloneDX 2.0, as a JSON-LD context and alignments to SPDX 3 and the shared vocabulary

SPDX 3 classes and properties are the base vocabulary wherever they fit.
The graph itself, collecting documents from many repositories, stays a separate project that uses this vocabulary.

## Consequences

- [0001](0001-why-this-project.md)'s decision to map CycloneDX 2.0, from its `2.0-dev` branch, still holds, as the first adaptor.
  Its reasons for rejecting SPDX 3 applied to choosing one standard, not to the shape of the graph.
- GitHub redirects the old `huwd/cyclonedx-ld` addresses to `huwd/security-ld`.
- The name is close to the W3C Credentials Community Group's [Security Vocabulary](https://w3id.org/security), which describes cryptographic proofs, not security findings.
  This repository is unrelated to it, and its namespace must not use `w3id.org/security`.
- The adaptor approach should be tested before many terms are written: load one system's SBOM as both CycloneDX and SPDX 3, and check how far SPDX 3's RDF goes unmapped and how well the two join on purls.
- SPDX 3.1's threat and control profile, when published, may provide terms this repository would otherwise define.
  Following the SPDX working group on threats and controls would show what's coming.

### Open questions

These carry over from [0001](0001-why-this-project.md), and still need decisions before the first terms are published:

- the namespace IRI
- how BOM-Link URNs and `refId`s become IRIs, judged against the existing debate in W3C linked-data work about IRIs, URNs and decentralised identifiers (DIDs)
- how terms are named
