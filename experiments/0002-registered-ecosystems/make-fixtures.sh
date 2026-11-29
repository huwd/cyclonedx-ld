#!/usr/bin/env bash
# Make experiment 0002's SBOMs: cdxgen, Syft and Trivy on the lockfile of one
# public app for each of npm, RubyGems and PyPI, with the tools pinned by
# this flake's Nixpkgs.
#
# Each app is fetched from GitHub at the commit below, and only its manifest
# and lockfile are scanned, in a folder named after the app, so that tools
# which name the root component after the folder they scanned give it the
# app's name.
#
#   make-fixtures.sh OUT-DIR
set -euo pipefail

# Tools come from this repository's pinned Nixpkgs, even when a step runs in
# another folder.
root=$(git rev-parse --show-toplevel)

out=$(realpath "$1")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() { nix shell --inputs-from "$root" "nixpkgs#$1" -c "${@:2}"; }

# app  repository@commit  cdxgen-type  files
apps=(
  "solid-oidc huwd/solid-oidc@51a829c2bbff53354c233aa017a6c624e91f62ba js package.json pnpm-lock.yaml"
  "learn_hanzi huwd/learn_hanzi@37e2151b61f8afa371983af2672009b18688dec6 ruby Gemfile Gemfile.lock"
  "houseprices huwd/houseprices@b2d79ee59e276ab592624a7f14ff23b7dfb0841c python pyproject.toml uv.lock"
)

for entry in "${apps[@]}"; do
  read -r app source type files <<<"$entry"
  repo=${source%@*} rev=${source#*@}
  src=$(nix flake prefetch --json "github:$repo/$rev" |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin)["storePath"])')
  mkdir "$work/$app"
  for f in $files; do cp "$src/$f" "$work/$app/"; done
  chmod -R u+w "$work/$app"

  (cd "$work/$app" && FETCH_LICENSE=false run cdxgen cdxgen --type "$type" --spec-version 2.0 \
    --no-install-deps --output "$out/$app.cdxgen.cdx.json" . >/dev/null 2>&1)
  run syft syft scan "dir:$work/$app" --quiet --output "cyclonedx-json=$out/$app.syft.cdx.json"
  # Trivy leaves out npm development dependencies unless asked; the others
  # include them, so ask, to compare like with like.
  run trivy trivy fs --quiet --include-dev-deps --format cyclonedx \
    --output "$out/$app.trivy.cdx.json" "$work/$app"
done

# The tools record the folders they scanned. Replace the random temporary
# folder with a fixed one, so regenerating the fixtures gives a small diff.
sed -i -e "s#${work}#/build#g" -e "s#$(basename "$work")#build#g" "$out"/*.cdx.json
