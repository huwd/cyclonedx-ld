# Run every check that must pass before committing
check: format-check docs-lint licence-lint
    @echo "All checks passed"

format-check:
    nix run --inputs-from . nixpkgs#nixfmt -- --check $(git ls-files '*.nix')

# Markdown structure checks
docs-lint:
    nix run --inputs-from . nixpkgs#markdownlint-cli2

# Check that every file has a licence (REUSE.toml)
licence-lint:
    nix run --inputs-from . nixpkgs#reuse -- lint

# Print the path of the pinned CycloneDX 2.0 schemas
schemas:
    nix build .#schemas --no-link --print-out-paths

# ── Experiment 0001: CycloneDX and SPDX 3 in one graph ─────────────────────

exp1 := "experiments/0001-cyclonedx-and-spdx3"

# Run experiment 0001 on the committed hello fixtures, or on other SBOMs:
#   just experiment-0001 SBOMNIX.cdx.json SYFT.cdx.json CDXGEN.cdx.json
experiment-0001 sbomnix=(exp1 + "/fixtures/hello.sbomnix.cdx.json") syft=(exp1 + "/fixtures/hello.syft.cdx.json") cdxgen=(exp1 + "/fixtures/security-ld-flake.cdxgen.cdx.json"):
    nix shell .#experiment-python -c {{exp1}}/run.sh \
      "$(nix build .#spdx-model --no-link --print-out-paths)" \
      "$(mktemp -d)" {{sbomnix}} sbomnix \
      {{syft}} Syft {{cdxgen}} cdxgen

# Regenerate the hello fixtures: sbomnix and Syft on the closure of
# nixpkgs#hello, and cdxgen on this repository's flake.lock
experiment-0001-fixtures:
    {{exp1}}/make-fixtures.sh {{exp1}}/fixtures

# Make the three SBOMs for another closure and flake, then run on them,
# printing only the summary tables:
#   just experiment-0001-on ~/.config/nixos-config/result laptop ~/.config/nixos-config
experiment-0001-on store-path name flake-dir:
    #!/usr/bin/env bash
    set -euo pipefail
    out=$(mktemp -d)
    read -r sbomnix syft cdxgen < <({{exp1}}/make-fixtures.sh "$out" {{store-path}} {{name}} {{flake-dir}} | tail -1)
    echo "SBOMs in $out" >&2
    nix shell .#experiment-python -c {{exp1}}/run.sh \
      "$(nix build .#spdx-model --no-link --print-out-paths)" "$out/results" --summary \
      "$sbomnix" sbomnix "$syft" Syft "$cdxgen" cdxgen

# ── Experiment 0002: npm, RubyGems and PyPI ────────────────────────────────

exp2 := "experiments/0002-registered-ecosystems"
exp3 := "experiments/0003-advisory-matching"
exp4 := "experiments/0004-cryptamap-mock"

# Run experiment 0002 on its fixtures, one app at a time
experiment-0002:
    #!/usr/bin/env bash
    set -euo pipefail
    model=$(nix build .#spdx-model --no-link --print-out-paths)
    for app in solid-oidc learn_hanzi houseprices; do
      echo "# $app"
      echo
      f={{exp2}}/fixtures/$app
      nix shell .#experiment-python -c {{exp1}}/run.sh "$model" "$(mktemp -d)" --summary \
        $f.cdxgen.cdx.json cdxgen $f.syft.cdx.json Syft $f.trivy.cdx.json Trivy
      echo
    done

# Regenerate experiment 0002's fixtures from the pinned app commits
experiment-0002-fixtures:
    {{exp2}}/make-fixtures.sh {{exp2}}/fixtures

# Run experiment 0003's first pass: match experiment 0002's SBOMs against a
# fresh OSV snapshot, and compare with osv-scanner and grype (needs the network)
experiment-0003:
    #!/usr/bin/env bash
    set -euo pipefail
    py=$(nix build .#experiment-python --no-link --print-out-paths)
    PATH="$py/bin:$PATH" {{exp3}}/run.sh "$(mktemp -d)"

# Run experiment 0003's second pass: replay 80 days of advisory history
# against experiment 0002's SBOMs (needs the network)
experiment-0003-replay:
    #!/usr/bin/env bash
    set -euo pipefail
    py=$(nix build .#experiment-python --no-link --print-out-paths)
    PATH="$py/bin:$PATH" {{exp3}}/replay.sh "$(mktemp -d)"

# Run experiment 0004: CryptaMap's mock CBOM of an AWS account, through this
# project's adaptor (needs the network)
experiment-0004:
    #!/usr/bin/env bash
    set -euo pipefail
    py=$(nix build .#experiment-python --no-link --print-out-paths)
    PATH="$py/bin:$PATH" {{exp4}}/run.sh "$(mktemp -d)"
