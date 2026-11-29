#!/usr/bin/env bash
# Make experiment 0001's SBOMs with the tools pinned by this flake's Nixpkgs:
#
# - NAME.sbomnix.cdx.json: sbomnix on the runtime closure of STORE-PATH
# - NAME.syft.cdx.json: Syft's Nix cataloger on the same closure
# - FLAKE.cdxgen.cdx.json: cdxgen on FLAKE-DIR's flake.lock, as CycloneDX 2.0,
#   where FLAKE is the folder's name
#
# With only OUT-DIR, it makes the committed fixtures: the closure of
# nixpkgs#hello, and this repository's flake.
#
# Syft finds Nix packages by scanning a directory for /nix/store paths, so it
# scans a folder of symlinks to the closure. cdxgen's Nix support reads
# flake.lock, so it describes flake inputs, not a closure.
#
#   make-fixtures.sh OUT-DIR [STORE-PATH NAME FLAKE-DIR]
set -euo pipefail

# Tools come from this repository's pinned Nixpkgs, even when a step runs in
# another folder.
root=$(git rev-parse --show-toplevel)

out=$(realpath "$1")
target=${2:-$(nix build --inputs-from "$root" nixpkgs#hello --no-link --print-out-paths)}
name=${3:-hello}
flake=$(realpath "${4:-.}")
flake_name=$( [ -n "${4:-}" ] && basename "$flake" || echo security-ld)
flake_name=${flake_name#.}-flake
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() { nix shell --inputs-from "$root" "nixpkgs#$1" -c "${@:2}"; }

target=$(realpath "$target")
run sbomnix sbomnix "$target" --cdx "$out/$name.sbomnix.cdx.json" \
  --spdx "$work/sbomnix.spdx.json" --csv "$work/sbomnix.csv" >/dev/null

mkdir -p "$work/root/nix/store"
for path in $(nix-store --query --requisites "$target"); do
  ln -s "$path" "$work/root/nix/store/"
done
run syft syft scan "dir:$work/root" --quiet --select-catalogers nix \
  --output "cyclonedx-json=$out/$name.syft.cdx.json"

mkdir "$work/flake"
cp "$flake/flake.nix" "$flake/flake.lock" "$work/flake/"
(cd "$work/flake" && FETCH_LICENSE=false run cdxgen cdxgen --type nix --spec-version 2.0 \
  --no-install-deps --output "$out/$flake_name.cdxgen.cdx.json" . >/dev/null)

# The tools record the folders they scanned. Replace the random temporary
# folder with a fixed one, so regenerating the fixtures gives a small diff.
sed -i -e "s#${work}#/build#g" -e "s#$(basename "$work")#build#g" \
  "$out/$name.syft.cdx.json" "$out/$flake_name.cdxgen.cdx.json"
echo "$out/$name.sbomnix.cdx.json $out/$name.syft.cdx.json $out/$flake_name.cdxgen.cdx.json"
