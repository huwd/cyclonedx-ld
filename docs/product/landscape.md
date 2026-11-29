# What else is out there

This page surveys the open standards, open-source vocabularies and open tools that a linked-data security graph could reuse, link to or learn from.
It covers the whole path from what software is present, through its vulnerabilities and the threats against it, to the controls and best practice that should hold, how an attack would be detected, and the evidence that the controls work.
Use it to decide what this project should define itself, what it should link to by IRI, and which formats most need an adaptor.

The scope is open standards and openly licensed work.
Commercial products are left out, except where a company publishes an open specification.

Last checked on 29 November 2026, from each project's repository and website.
Versions, licences and activity change, so check a project before depending on it.

## Summary

- **Most security standards are documents, not linked data.**
  [CycloneDX](https://cyclonedx.org/), [OSCAL](https://pages.nist.gov/OSCAL/), [CSAF](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html), [OSV](https://ossf.github.io/osv-schema/), [STIX](https://oasis-open.github.io/cti-documentation/), [Gemara](https://gemara.openssf.org/) and [Security Insights](https://github.com/ossf/security-insights) are all defined by JSON or XML schemas, or CUE.
  Joining them needs a mapping for each one.
  [OpenVEX](https://openvex.dev/) is the exception: its documents are JSON-LD, so they're already RDF.
- **A few are native RDF:** [SPDX 3.0](https://spdx.dev/), [D3FEND](https://d3fend.mitre.org/), the [Unified Cyber Ontology (UCO)](https://unifiedcyberontology.org/) and [CASE](https://caseontology.org/), and the W3C [Data Privacy Vocabulary](https://w3id.org/dpv) and its [risk extension](https://w3id.org/dpv/risk).
  These can be linked to directly.
- **Nobody publishes RDF for best practice and its evaluation.**
  OSCAL, for control catalogues and assessment results, and Gemara, for layered controls and evaluations, are the open standards for best practice, and neither has an RDF form.
  That is the gap between "best practice" and "findings a machine can query", and the largest opportunity for this project after CycloneDX itself.
- **The open RDF graphs of [CVE](https://www.cve.org/), [CWE](https://cwe.mitre.org/) and [CAPEC](https://capec.mitre.org/) have lapsed.**
  The [SEPSES knowledge graph](https://www.sepses.org/) built one, but its graph's address, `w3id.org/sepses/cyber-kg`, now leads to a page that doesn't exist.
  CWE and CAPEC have no official RDF form or dereferenceable IRIs.
- **The closest open equivalent of a cross-repository security graph is [GUAC](https://guac.sh/)**, which joins SBOMs, [SLSA](https://slsa.dev/) provenance and VEX in a graph database.
  It uses GraphQL, not RDF, and doesn't model threats or controls.

## How to read the tables

Each entry has a **fit** for this project:

| Fit | Meaning |
| --- | --- |
| Link | native RDF, or stable IRIs: refer to its terms or records by IRI, and don't redefine them |
| Align | an RDF vocabulary that covers the same ground: map equivalent terms, such as with `owl:equivalentClass` or `skos:closeMatch` |
| Map | a JSON or XML standard: a converter or JSON-LD context would bring it into the graph |
| Learn | a tool or project to learn from, not to depend on |
| Watch | relevant, but not ready or not yet needed |

"Native RDF" means the project publishes RDF itself, such as Turtle, JSON-LD or OWL, not only JSON.

## Identity

Joining documents depends on everyone naming the same thing the same way.

| Standard | What it identifies | Format | Status | Fit |
| --- | --- | --- | --- | --- |
| [Package URL (purl)](https://github.com/package-url/purl-spec) | a package, independent of where it's distributed | URL syntax | ECMA-427, 1st edition, approved December 2025 | Link: purls are already IRIs, and most SBOM tools emit them |
| [SWHID](https://www.swhid.org/) | a source artefact by content hash: file, directory, commit, release | URI syntax | ISO/IEC 18670:2025 | Link, for source provenance |
| [OmniBOR](https://github.com/omnibor/spec) | build inputs, by Git object ID | identifier and graph | specification, last changed November 2025 | Watch |
| [CPE](https://nvd.nist.gov/products/cpe) | products, in NVD's dictionary | string syntax | NIST | Map: CPE strings are not IRIs, and loose CPE matching is a common source of findings against the wrong product |

## Inventory and provenance

| Standard | What it covers | Format | Licence | Status | Fit |
| --- | --- | --- | --- | --- | --- |
| [CycloneDX 2.0](https://github.com/CycloneDX/specification/tree/2.0-dev) | bills of materials, plus threats, risks, controls, requirements and evidence | JSON Schema, in 35 modules | Apache-2.0 | unreleased; `2.0-dev` branch | the first adaptor |
| [SPDX 3.0](https://github.com/spdx/spdx-3-model) | bills of materials, with security, build, AI and dataset profiles; the security profile covers VEX, CVSS, EPSS, KEV and SSVC | native RDF: an OWL model with SHACL shapes, serialised as JSON-LD | see the repository | 3.0.1 released December 2024; 3.1-RC1 January 2026, adding Safety, Service, Hardware, Supply chain and Operations profiles | Base vocabulary: already RDF, so its classes are used wherever they fit, and SPDX 3 documents need little adapting ([ADR 0002](../decisions/0002-rename-to-security-ld-with-format-adaptors.md)) |
| [Cybersecurity Ontology Network](https://github.com/tecnomod-um/CybersecurityOntologyNetwork) | an OWL 2 ontology based on CycloneDX 1.x, with vulnerability and NVD ontologies and SHACL shapes | native RDF | CC0-1.0 | FOIS 2024 paper; last changed October 2025 | Align, and borrow from its vulnerability modelling |
| [SLSA](https://github.com/slsa-framework/slsa) and [in-toto attestations](https://github.com/in-toto/attestation) | build provenance and signed claims about artefacts | JSON | see the repositories | active | Map: provenance becomes evidence for controls |
| [Transparency Exchange API](https://github.com/CycloneDX/transparency-exchange-api) | discovering and distributing BOMs and attestations | API specification | Apache-2.0 | active | Watch, for how a cross-repository graph could collect documents |

## Vulnerabilities and exploitability

| Standard | What it covers | Format | Licence | Status | Fit |
| --- | --- | --- | --- | --- | --- |
| [CVE record format](https://github.com/CVEProject/cve-schema) | the CVE record itself | JSON 5.x | CC0-1.0 | active | Link: name CVEs by IRI, such as their NVD pages |
| [OSV](https://github.com/ossf/osv-schema) | vulnerabilities in open-source packages, with affected ranges in each ecosystem's versions | JSON | Apache-2.0 | active | Map |
| [CSAF](https://github.com/oasis-tcs/csaf) | security advisories, with a VEX profile | JSON | see the repository | 2.0 is an OASIS Standard and ISO/IEC 20153:2025; 2.1 still a committee draft in September 2026 | Map |
| [OpenVEX](https://github.com/openvex/spec) | VEX statements | JSON-LD context, so close to native RDF | CC0-1.0 | active | Link: its terms are already defined in a JSON-LD context |
| [SSVC](https://github.com/CERTCC/SSVC) | decision trees for prioritising vulnerabilities by stakeholder | JSON | see the repository | release 2026.10.0 | Map: its decision points could become terms that triage statements cite |
| [CVSS 4.0](https://www.first.org/cvss/v4-0/), [EPSS](https://www.first.org/epss/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | severity, likelihood of exploitation, and known exploitation | scores and JSON feeds | FIRST and CISA terms | active | Map, as ratings and evidence on findings |
| [SEPSES knowledge graph](https://github.com/sepses/cyber-kg-converter) | CVE, CWE, CAPEC, CPE and CVSS as one RDF graph | native RDF | converter MIT | inactive: converter last changed November 2024; `w3id.org/sepses/cyber-kg` returns 404 and the SPARQL endpoint doesn't respond | Learn: its vocabularies show one way to model these sources |

## Weaknesses, attacks and threat intelligence

| Standard | What it covers | Format | Licence | Status | Fit |
| --- | --- | --- | --- | --- | --- |
| [CWE](https://cwe.mitre.org/) and [CAPEC](https://capec.mitre.org/) | weakness types, and attack patterns that exploit them | XML downloads | MITRE terms of use | active | Map: no official RDF or dereferenceable IRIs, so a graph has to mint or borrow them |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) and [ATLAS](https://github.com/mitre-atlas/atlas-data) | adversary tactics and techniques, for enterprise, mobile, ICS and AI systems | STIX 2.1 JSON; ATLAS as YAML | MITRE terms of use | active | Link: D3FEND already gives ATT&CK techniques RDF classes |
| [STIX 2.1](https://github.com/oasis-open/cti-stix2-json-schemas) | threat intelligence: actors, campaigns, indicators, vulnerabilities | JSON | schemas BSD-3-Clause | OASIS Standard | Map |
| [LinkML model of STIX 2.1](https://w3id.org/lmodel/stix/schema) | STIX 2.1 as a LinkML schema whose keys are STIX's own property names, with mappings to UCO | LinkML, which can generate RDF | Apache-2.0 | active | Learn: the same approach this project takes for CycloneDX, so worth comparing |
| [UCO](https://github.com/ucoProject/UCO) and [CASE](https://github.com/casework/CASE) | cyber observables, actions and investigations | native RDF: OWL and SHACL | Apache-2.0 | UCO 1.5.0, July 2026 | Align, for observables and evidence |
| [MISP taxonomies](https://github.com/MISP/misp-taxonomies) | shared tags for classifying intelligence | JSON | see the repository | active | Watch |

## Threat modelling and countermeasures

| Standard | What it covers | Format | Licence | Status | Fit |
| --- | --- | --- | --- | --- | --- |
| CycloneDX 2.0 [`threat`](https://github.com/CycloneDX/specification/blob/2.0-dev/schema/2.0/modules/cyclonedx-threat-2.0.schema.json), [`blueprint`](https://github.com/CycloneDX/specification/blob/2.0-dev/schema/2.0/modules/cyclonedx-blueprint-2.0.schema.json), [`risk`](https://github.com/CycloneDX/specification/blob/2.0-dev/schema/2.0/modules/cyclonedx-risk-2.0.schema.json) | threats, attack trees and paths, trust boundaries and data flows, and inherent, residual and target risk | JSON Schema | Apache-2.0 | unreleased | covered by the CycloneDX adaptor |
| [D3FEND](https://github.com/d3fend/d3fend-ontology) | defensive techniques, mapped to the ATT&CK techniques they counter, plus digital artefacts | native RDF: OWL 2 DL, as Turtle, JSON-LD and RDF/XML | MIT | active; 0.26.x releases in 2026 | Link: name countermeasures by D3FEND class, and let its mappings connect controls to ATT&CK |
| SPDX 3.1 threats and controls | a planned profile integrating ATT&CK and D3FEND, according to the [3.1 roadmap](https://spdxai.github.io/assets/20260201-spdx31-fosdem.pdf) | native RDF | see the SPDX repository | on the roadmap to 3.1-RC2, with a weekly working group; no date | Watch: may provide terms this project would otherwise define |
| [Open Threat Model (OTM)](https://github.com/iriusrisk/OpenThreatModel) | a tool-neutral threat model: components, trust zones, data flows, threats, mitigations | JSON or YAML | CC-BY-SA-4.0 | open specification from IriusRisk; last changed December 2025 | Map: a source of threat models to import |
| [Threagile](https://github.com/Threagile/threagile) | threat modelling as code, with risk rules run against a model | YAML | MIT | last changed April 2026 | Learn: rules evaluated against a model are the pattern this graph needs |
| [OWASP Threat Dragon](https://github.com/OWASP/threat-dragon) | a threat-modelling tool with STRIDE, LINDDUN and other methods | JSON | Apache-2.0 | active | Map: a source of threat models to import |

## Detection and response

CycloneDX 2.0 reaches into detection.
Its `threat` module records indicators of compromise and indicators of attack for each threat, and detection signatures typed as YARA, Snort, regular expression, hash or behaviour.
Its `behavior` module describes how a component is declared to behave and how it was observed to behave.
So a threat in the graph can carry the rules that detect it, and evidence that a detection fired can sit beside the controls that should have prevented it.

Response is different: playbooks and commands describe actions to take, which CycloneDX doesn't model, so a graph would link to them, not contain them.

| Standard | What it covers | Format | Licence | Status | Fit |
| --- | --- | --- | --- | --- | --- |
| CycloneDX 2.0 [`threat`](https://github.com/CycloneDX/specification/blob/2.0-dev/schema/2.0/modules/cyclonedx-threat-2.0.schema.json) indicators and signatures, and [`behavior`](https://github.com/CycloneDX/specification/blob/2.0-dev/schema/2.0/modules/cyclonedx-behavior-2.0.schema.json) | indicators of compromise and attack, typed detection signatures, and declared and observed behaviour | JSON Schema | Apache-2.0 | unreleased | covered by the CycloneDX adaptor |
| [YARA](https://virustotal.github.io/yara/) | pattern-matching rules for files and memory | rule language | BSD-3-Clause | active, with a Rust rewrite, [YARA-X](https://github.com/VirusTotal/yara-x) | Map: one of CycloneDX's signature types |
| [Snort](https://www.snort.org/) | network intrusion detection rules | rule language | see the [repository](https://github.com/snort3/snort3) | active | Map: one of CycloneDX's signature types |
| [Sigma](https://sigmahq.io/) | detection rules for log events, independent of any one SIEM | YAML, defined by the [Sigma specification](https://github.com/SigmaHQ/sigma-specification) | see the repository | active | Map: not one of CycloneDX's signature types, so a threat would refer to a Sigma rule by link |
| STIX 2.1 indicators | detection patterns shared as threat intelligence | JSON | see STIX above | OASIS Standard | Map, through the STIX entries above |
| [OCSF](https://schema.ocsf.io/) | a common schema for security events and findings | JSON, from the [schema repository](https://github.com/ocsf/ocsf-schema) | Apache-2.0 | active | Watch: its finding classes could carry scanner and evaluation results into the graph |
| [OpenC2](https://openc2.org/) | standard commands for automated response | JSON | see the [repository](https://github.com/oasis-tcs/openc2-oc2ls) | OASIS; language specification last changed May 2024 | Watch |
| [CACAO](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html) | security playbooks: the steps of a response, as a workflow | JSON, with [schemas](https://github.com/oasis-open/cacao-json-schemas) | schemas Apache-2.0 | OASIS, version 2.0; schemas last changed August 2024 | Watch: a control or risk response could link to the playbook that carries it out |

## Controls, best practice and evaluation

This layer turns "what good looks like" into checks a machine can run, and records the results.

| Standard | What it covers | Format | Licence | Status | Fit |
| --- | --- | --- | --- | --- | --- |
| [OSCAL](https://github.com/usnistgov/OSCAL) | control catalogues, such as NIST SP 800-53, profiles, system security plans, assessment plans and results, and plans of action | JSON, XML and YAML; no RDF form found | see the repository | 1.2.3, August 2026 | Map: the fullest open model of controls and assessment results |
| [Gemara](https://github.com/gemaraproj/gemara) | a layered model of governance, risk and compliance: guidance, threat-informed controls, policy, evaluation and enforcement | CUE schemas, with a Go SDK | Apache-2.0 | OpenSSF; 1.6.0, September 2026 | Map: its evaluation layer records results against control IDs, which is what a finding is |
| [OSPS Baseline](https://github.com/ossf/security-baseline) | baseline security controls for open-source projects, written as Gemara controls | YAML | Apache-2.0 | active | Map: a ready-made control catalogue for repositories |
| [FINOS Common Cloud Controls](https://github.com/finos/common-cloud-controls) | threats and controls for cloud services, written as Gemara documents | YAML | see the repository | active | Learn |
| [Privateer](https://github.com/privateerproj/pvtr) | runs Gemara evaluations through plugins | Go | Apache-2.0 | active | Learn |
| [Security Insights](https://github.com/ossf/security-insights) | a project's own security facts: policy, contacts, tools, distribution | YAML | see the repository | 2.2.0 | Map |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | automated checks of repository security practices | JSON results | Apache-2.0 | active | Map: results become evidence against controls |
| [ComplianceAsCode](https://github.com/ComplianceAsCode/content) | hardening rules and checks for operating systems, as SCAP (XCCDF and OVAL), Bash and Ansible | XML and YAML | see the repository | active | Learn: its rule structure is a model for turning configuration checks into evidence |
| [OWASP ASVS](https://github.com/OWASP/ASVS) | application security verification requirements | Markdown, with JSON and CSV exports | CC-BY-SA-4.0 | active | Map: a requirements catalogue |
| [OpenCRE](https://github.com/OWASP/OpenCRE) | links between standards: ASVS, OWASP Top 10, CWE, CAPEC, NIST SP 800-53, ISO/IEC 27001 and others, through shared common requirements | a graph behind an API | CC0-1.0 | active | Link or map: its common requirements could connect a control in one framework to the others |

## Privacy and data

CycloneDX 2.0 also covers privacy.
Its [`data` module](https://github.com/CycloneDX/specification/blob/2.0-dev/schema/2.0/modules/cyclonedx-data-2.0.schema.json) defines data profiles: the data a component handles, its subjects, purposes and classification, and the jurisdictions, regulations and governance that apply.
Its risk module lists `privacy` as a risk domain alongside `security`, so a privacy risk sits in the same graph as a vulnerability.

| Standard | What it covers | Format | Licence | Status | Fit |
| --- | --- | --- | --- | --- | --- |
| CycloneDX 2.0 `data` | data profiles: data objects, subjects, purposes, classification, jurisdictions, regulations and governance | JSON Schema | Apache-2.0 | unreleased | covered by the CycloneDX adaptor |
| [Data Privacy Vocabulary (DPV)](https://w3id.org/dpv) | personal data categories, purposes, legal bases, processing, and technical and organisational measures, with extensions for risk, law and technology | native RDF | W3C Community Group report; see the [repository](https://github.com/w3c-cg/dpv) | 2.x; its repository holds versions up to 2.3 | Align: map CycloneDX's purposes, subjects and data classifications to DPV concepts, and its measures to controls |

## Linked-data building blocks

General vocabularies that a security graph should use, not reinvent.

| Vocabulary | Use here |
| --- | --- |
| [PROV-O](https://www.w3.org/TR/prov-o/) | who or what produced each statement, from which inputs, and when, including whether a person or an AI agent drafted it |
| [SHACL](https://www.w3.org/TR/shacl/) | rules that statements must follow, such as an accepted risk needing an expiry date and a mitigation |
| [SKOS](https://www.w3.org/TR/skos-reference/) | enumerations such as analysis states and exploitability levels, and loose mappings to other vocabularies |
| [DCAT](https://www.w3.org/TR/vocab-dcat-3/) | describing the published datasets: each repository's graphs, and the aggregate |
| [DPV risk extension](https://w3id.org/dpv/risk) | a W3C Community Group vocabulary for risks, consequences, impacts, risk levels and mitigations, based on the ISO 31000 series; an alignment target for CycloneDX 2.0's risk module |
| [LinkML](https://github.com/linkml/linkml-model) | a modelling language that generates JSON Schema, SHACL, OWL and JSON-LD contexts from one schema; a possible way to build this vocabulary, as the STIX model does |

## Graph tools

| Tool | What it does | Fit |
| --- | --- | --- |
| [GUAC](https://github.com/guacsec/guac) | collects SBOMs, SLSA provenance, VEX, OSV and Scorecard results into one graph, and answers questions such as "which artefacts include this vulnerable package?"; Apache-2.0, OpenSSF | Learn: the closest open equivalent of the cross-repository graph that [ADR 0001](../decisions/0001-why-this-project.md) describes, built on GraphQL and a graph database, without threats or controls |
| [Dependency-Track](https://github.com/DependencyTrack/dependency-track) | tracks components and vulnerabilities across many projects' CycloneDX SBOMs, with VEX-based triage; Apache-2.0, OWASP | Learn: shows what triage across projects needs in practice |
| [Oxigraph](https://github.com/oxigraph/oxigraph) | an RDF store and SPARQL engine, with a WASM build for browsers | Watch: a candidate for querying the graph, including from a static page in a browser |

## What this means for security-ld

These are the options the survey suggests.
Choosing between them needs decision records.

- **Link out, don't redefine.**
  Purls, CVE records, ATT&CK techniques, D3FEND countermeasures, PROV-O and the DPV risk concepts already have IRIs or RDF terms.
  The vocabulary should refer to them, for example by mapping a CycloneDX technique ID to its D3FEND ATT&CK class.
- **Build on SPDX 3, and align with UCO and the Cybersecurity Ontology Network** where they model the same thing, so data described in any of them can be queried together.
  [ADR 0002](../decisions/0002-rename-to-security-ld-with-format-adaptors.md) makes SPDX 3 the base vocabulary, with CycloneDX as the first adaptor.
- **Treat OSCAL and Gemara as the next mappings after CycloneDX.**
  Their control catalogues and evaluation results, in RDF and joined to CycloneDX controls and components, are what would turn best practice into findings that a person or an AI agent can query.
  Nobody has published that yet.
- **Mint IRIs for CWE and CAPEC carefully, or not at all.**
  With SEPSES gone, there is no maintained RDF form for them.
  A thin, shared set of IRIs would help every project, but it's a separate job from this project.
- **Align CycloneDX data profiles with DPV.**
  DPV already names purposes, data categories, legal bases and protective measures in RDF, so the vocabulary can map to it instead of minting its own privacy terms.
- **Compare approaches with the LinkML model of STIX.**
  It keeps STIX's own property names so that STIX JSON validates unchanged, which is the property a JSON-LD context for CycloneDX needs too.

## Not covered

- Commercial platforms and feeds, by design.
- AI and machine-learning governance: CycloneDX 2.0 has an `ai-ml` module, not surveyed here.

## How this survey was done

On 29 November 2026, the projects were found through web searches and GitHub searches, from prior knowledge of the field, and from what each project links to.
Licences, latest releases and the date of each repository's last change come from the GitHub API.
Versions and standardisation status come from each project's site or repository.
"See the repository" means the project uses its own licence terms, or a different licence for its specification and its code.
GitLab, Codeberg and academic work without a published repository were not searched exhaustively.
