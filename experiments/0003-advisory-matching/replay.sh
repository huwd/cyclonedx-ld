#!/usr/bin/env bash
# Run experiment 0003, pass 2: replay the history of GitHub's reviewed
# advisories and PyPA's advisories, from their first commits after 29 August
# 2026 to the pinned commits below, against experiment 0002's cdxgen SBOMs,
# and print the results.
#
#   replay.sh OUT-DIR
#
# It needs the network, to make partial clones of both repositories: about
# 200 MB, fetching only the files the replay reads. Run it with the
# experiment's Python on PATH: `just experiment-0003-replay` does that.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
exp1=$here/../0001-cyclonedx-and-spdx3
fixtures=$here/../0002-registered-ecosystems/fixtures
out=$(realpath "$1")
mkdir -p "$out/inventory"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# -B: replay.py imports match.py and osv_to_rdf.py, so don't leave a bytecode cache here.
py() { python3 -I -B "$here/$1" "${@:2}"; }

since=2026-08-29
# name  repository  pinned commit  paths the replay reads
repos=(
  "ghsa https://github.com/github/advisory-database.git e79873e2e072bc72801cf766a3ddb14325111bbd /advisories/github-reviewed/"
  "pypa https://github.com/pypa/advisory-database.git de416c2ec7dc0ac4b6fed31e963e38d777723e38 /vulns/"
)
for entry in "${repos[@]}"; do
  read -r name url commit paths <<<"$entry"
  git clone --quiet --filter=blob:none --no-checkout --shallow-since="$since" "$url" "$work/$name"
  git -C "$work/$name" sparse-checkout set --no-cone "$paths"
  # Checking out fetches, in one batch, every advisory as it is at the pin.
  git -C "$work/$name" checkout --quiet --detach "$commit"
done

for app in solid-oidc learn_hanzi houseprices; do
  python3 -I -B "$exp1/to_nquads.py" cyclonedx "$fixtures/$app.cdxgen.cdx.json" \
    "$exp1/cyclonedx-context.jsonld" "cdxgen, $app" "$out/inventory/$app.nq" >&2
done

echo "## Replay"
echo
py replay.py "$out" "$work/ghsa" "$work/pypa" "$out"/inventory/*.nq
for q in triage-status triage-changes untriaged-aliases; do
  echo
  echo "## $q"
  echo
  py query.py "$here/queries/$q.rq" "$out/replay.nq"
done
