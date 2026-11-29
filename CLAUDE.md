# Working in this repository

This repository publishes a linked-data vocabulary for a security graph, and adaptors that bring existing formats into it, starting with CycloneDX 2.0 ([0001](docs/decisions/0001-why-this-project.md), [0002](docs/decisions/0002-rename-to-security-ld-with-format-adaptors.md)).

## Making changes

- Work on a branch, open a pull request, and merge it with a merge commit.
  Squash merges are not used, and neither is "rebase and merge", which breaks commit signatures.
- Commit unsigned and without a sign-off, with these trailers: `Assisted-by: <tool>:<model>` or `Generated-by: <tool>:<model>`, then `Co-Authored-By`.
  Use `git -c commit.gpgsign=false commit`, and no `-s`.
  The maintainer runs `git sign-off` to sign, sign off and mark the pull request ready, so don't sign off, force-push over their signed commits or merge pull requests unless they ask.
- Pushes authenticate through Bitwarden, which asks the maintainer to approve them, so warn the maintainer before pushing.
- Run `just check` before committing.
  Don't pipe its output through `tail` or `head`, because that hides failures.
- Every file needs a licence in `REUSE.toml`: CC-BY-4.0 for the vocabulary and documentation, Apache-2.0 for code.

## Adaptors

- Use SPDX 3 classes and properties wherever they fit, and define a term here only when neither SPDX 3 nor a shared vocabulary such as PROV-O has one ([0002](docs/decisions/0002-rename-to-security-ld-with-format-adaptors.md)).
- Never use `w3id.org/security` for this project's terms: it belongs to the W3C Credentials Community Group's Security Vocabulary.

### Following CycloneDX 2.0

- The `cyclonedx-spec` flake input pins the `2.0-dev` branch; `just schemas` prints the path of the pinned schemas.
- Base terms on the pinned schemas, not on the CycloneDX website or memory of 1.x, because 2.0 renames fields such as `bom-ref` to `refId`.
- A change that moves the pin also updates the context and vocabulary for what changed.

## Documentation

- Follow the [style guide](docs/style-guide.md), and run `just docs-lint` on changed Markdown.
- Record significant decisions in [`docs/decisions/`](docs/decisions/README.md), especially anything that changes a published IRI or term.
