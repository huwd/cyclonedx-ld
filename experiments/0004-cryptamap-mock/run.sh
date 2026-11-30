#!/usr/bin/env bash
# Run experiment 0004: build CryptaMap at a pinned commit, run its mock scan
# with AWS access disabled, and test its CBOM against this project's tools.
#
#   run.sh OUT-DIR
#
# It needs the network, to clone CryptaMap and download its Go modules.
# Run it with the experiment's Python on PATH: `just experiment-0004` does
# that.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
exp1=$here/../0001-cyclonedx-and-spdx3
query=$here/../0003-advisory-matching/query.py
out=$(realpath "$1")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() { nix shell --inputs-from "$root" "nixpkgs#$1" -c "${@:2}"; }

commit=2edb0c4a37393f164c42e8bc7f8420d783fbcde1
git clone --quiet https://github.com/aws-samples/sample-CryptaMap.git "$work/src"
git -C "$work/src" checkout --quiet --detach "$commit"
(cd "$work/src" && run go env GOPATH="$work/gopath" GOCACHE="$work/gocache" GOFLAGS="-mod=readonly -modcacherw" \
  GOTOOLCHAIN=local CGO_ENABLED=0 go build -o "$work/cryptamap" ./cmd/cryptamap)

# Mock mode makes no AWS calls; this also leaves it no credentials to use.
env -u AWS_PROFILE -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
  AWS_EC2_METADATA_DISABLED=true AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
  "$work/cryptamap" --mock --mock-scale 10 --regions us-east-1 --output-dir "$out/scan" >&2
cbom=$(ls "$out"/scan/cryptamap-scan-*-us-east-1-*.cbom.json)

cdxgen=$(nix build --inputs-from "$root" nixpkgs#cdxgen --no-link --print-out-paths)
echo "## Valid CycloneDX 1.7?"
echo
run check-jsonschema check-jsonschema --base-uri "file://$cdxgen/lib/data/" \
  --schemafile "$cdxgen/lib/data/bom-1.7.schema.json" "$cbom"
echo
echo "## What CycloneDX 2.0 would lose"
echo
"$cdxgen/bin/cdxgen-convert" -i "$cbom" --to 2.0 --fail-on-loss -o "$out/cbom.cdx2.json" 2>&1 || true
echo
python3 -I -B "$exp1/to_nquads.py" cyclonedx "$cbom" "$exp1/cyclonedx-context.jsonld" \
  "CryptaMap mock, CycloneDX 1.7" "$out/cbom.nq" >&2
echo "## Terms the adaptor leaves unaligned"
echo
python3 -I -B "$query" "$exp1/queries/unaligned-terms.rq" "$out/cbom.nq"
echo
echo "## Posture by resource type"
echo
python3 -I -B "$query" "$here/queries/posture.rq" "$out/cbom.nq"
