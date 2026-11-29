# Decision records

Significant decisions about this repository's vocabulary and adaptors, one per file, with the context and the options that lost.
Each record follows Michael Nygard's format: a short Markdown file with a title, status, context, decision and consequences.
It adds three things:

- a short, plain-language summary at the top, so readers can understand the decision quickly
- an "Options considered" section, because the options that lost are often the most useful part
- separate "Decided" and "Recorded" dates, because a record may be written after the decision it describes

## When to write one

Write a record when a decision:

- changes an IRI, a term or a mapping that published documents may already use
- chooses between real alternatives, and the losing options are worth remembering
- would leave a future reader asking "why is it like this?"

## How to write one

1. Copy [`template.md`](template.md) to `NNNN-short-slug.md`, using the next free number.
2. Fill in every section, starting with a short, plain-language summary.
3. List the options that lost and why.
4. Link the discussion.
5. Add the record to the index below, then run `just check`.

Name the people who decided in the "Decided by" line, by GitHub handle.
Avoid "I" and "we", so a record reads the same whoever wrote it.

## Index

| Record | Status |
| --- | --- |
| [0001. Publish a linked-data vocabulary for CycloneDX 2.0, tracking its development branch](0001-why-this-project.md) | Accepted; scope changed by 0002 |
| [0002. Rename to security-ld, and treat CycloneDX as one adaptor aligned to SPDX 3](0002-rename-to-security-ld-with-format-adaptors.md) | Accepted |
| [0003. Make SBOMs in each repository's CI at each stage, for an aggregator to collect](0003-make-sboms-in-each-repositorys-ci-at-each-stage.md) | Accepted |
| [0004. Match SBOMs to advisories through a separate advisory graph](0004-match-sboms-to-advisories-through-a-separate-advisory-graph.md) | Proposed |
