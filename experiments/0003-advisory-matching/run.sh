#!/usr/bin/env bash
# Run experiment 0003, pass 1: match experiment 0002's cdxgen SBOMs against a
# fresh OSV snapshot, compare the matches with osv-scanner and grype on the
# same lockfiles, and print the comparison and the explanation query.
#
#   run.sh OUT-DIR
#
# It needs the network: it fetches advisories from OSV's API, each app from
# GitHub at experiment 0002's pinned commit, and grype's database. Run it
# with the experiment's Python on PATH: `just experiment-0003` does that.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
exp1=$here/../0001-cyclonedx-and-spdx3
fixtures=$here/../0002-registered-ecosystems/fixtures
out=$(realpath "$1")
mkdir -p "$out/inventory" "$out/references"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# -B: compare_matches.py imports osv_to_rdf.py, so don't leave a bytecode cache here.
py() { python3 -I -B "$here/$1" "${@:2}"; }
run() { nix shell --inputs-from "$root" "nixpkgs#$1" -c "${@:2}"; }

# app  repository@commit  lockfile files, as in experiment 0002
apps=(
  "solid-oidc huwd/solid-oidc@51a829c2bbff53354c233aa017a6c624e91f62ba package.json pnpm-lock.yaml"
  "learn_hanzi huwd/learn_hanzi@37e2151b61f8afa371983af2672009b18688dec6 Gemfile Gemfile.lock"
  "houseprices huwd/houseprices@b2d79ee59e276ab592624a7f14ff23b7dfb0841c pyproject.toml uv.lock"
)
names=()

for entry in "${apps[@]}"; do
  read -r app source manifest lockfile <<<"$entry"
  names+=("$app")
  python3 -I "$exp1/to_nquads.py" cyclonedx "$fixtures/$app.cdxgen.cdx.json" \
    "$exp1/cyclonedx-context.jsonld" "cdxgen, $app" "$out/inventory/$app.nq" >&2

  src=$(nix flake prefetch --json "github:${source%@*}/${source#*@}" |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin)["storePath"])')
  mkdir "$work/$app"
  cp "$src/$manifest" "$src/$lockfile" "$work/$app/"
  chmod -R u+w "$work/$app"
  # osv-scanner exits 1 when it finds vulnerabilities, which isn't a failure here.
  (cd "$work/$app" && run osv-scanner osv-scanner scan source --format json -L "$lockfile" \
    >"$out/references/$app.osv-scanner.json" 2>/dev/null) || [ $? -eq 1 ]
  run grype grype "dir:$work/$app" --quiet --output json >"$out/references/$app.grype.json"
done

py fetch_osv.py "$out/osv" "${fixtures}"/{solid-oidc,learn_hanzi,houseprices}.cdxgen.cdx.json
py osv_to_rdf.py "$out/osv" "$out/advisories.nq"
py match.py "$out/matches.nq" "$out"/inventory/*.nq "$out/advisories.nq"

echo "## Matches compared with osv-scanner and grype"
echo
py compare_matches.py "$out/osv" "$out/matches.nq" "$out/inventory" "$out/references" "${names[@]}"
echo "## Why each package matched"
echo
py query.py "$here/queries/explain-matches.rq" "$out"/inventory/*.nq "$out/advisories.nq" "$out/matches.nq"
