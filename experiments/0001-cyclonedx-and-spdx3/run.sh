#!/usr/bin/env bash
# Run experiment 0001's steps on one set of SBOMs, and print the results as
# Markdown. Experiment 0002 reuses it for other ecosystems.
#
#   run.sh SPDX-MODEL-DIR OUT-DIR [--summary] BASE.cdx.json BASE-TOOL [OTHER.cdx.json TOOL]...
#
# SPDX-MODEL-DIR holds SPDX 3.0.1's spdx-context.jsonld and spdx-model.ttl
# (`nix build .#spdx-model`). The BASE SBOM is also converted to SPDX 3.0.1,
# and that and every CycloneDX SBOM go into one store. Each SBOM is named by
# the TOOL that wrote it, such as sbomnix or Syft. --summary leaves out the
# per-package and per-edge tables, which run to thousands of rows for a
# whole system. Run it with the experiment's Python on PATH:
# `just experiment-0001` does both.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
model=$1 out=$2
shift 2
summary=false
if [ "${1:-}" = --summary ]; then
  summary=true
  shift
fi
base=$1 base_tool=$2
shift 2
mkdir -p "$out"

py() { python3 -I "$here/$1" "${@:2}"; }
spec() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["specVersion"])' "$1"; }

py cdx_to_spdx3.py "$base" "$out/base.spdx3.jsonld" >&2
py to_nquads.py cyclonedx "$base" "$here/cyclonedx-context.jsonld" "$base_tool, CycloneDX $(spec "$base")" "$out/base.cdx.nq" >&2
py to_nquads.py spdx3 "$out/base.spdx3.jsonld" "$model/spdx-context.jsonld" "$base_tool, converted to SPDX 3.0.1" "$out/base.spdx3.nq" >&2

n=0
while [ $# -ge 2 ]; do
  n=$((n + 1))
  py to_nquads.py cyclonedx "$1" "$here/cyclonedx-context.jsonld" "$2, CycloneDX $(spec "$1")" "$out/other-$n.cdx.nq" >&2
  shift 2
done

queries=("$here/queries/packages-per-document.rq" "$here/queries/join-summary.rq")
if [ "$summary" = false ]; then
  queries+=("$here/queries/package-join.rq" "$here/queries/dependency-edges.rq")
fi
queries+=("$here/queries/edge-summary.rq" "$here/queries/exact-purl-disagreements.rq" "$here/queries/unaligned-terms.rq")

py compare.py "$model/spdx-model.ttl" "$model/spdx-context.jsonld" "$out/base.spdx3.jsonld" \
  "$out"/*.nq "$here/queries/normalise-purls.ru" "${queries[@]}"
