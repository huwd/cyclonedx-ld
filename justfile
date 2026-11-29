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
