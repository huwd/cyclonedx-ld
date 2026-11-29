#!/usr/bin/env bash
# Run experiment 0001 on one set of SBOMs, and print the results as Markdown.
#
#   run.sh SPDX-MODEL-DIR OUT-DIR SBOMNIX.cdx.json [OTHER.cdx.json TOOL]...
#
# SPDX-MODEL-DIR holds SPDX 3.0.1's spdx-context.jsonld and spdx-model.ttl
# (`nix build .#spdx-model`). The sbomnix SBOM is converted to SPDX 3.0.1, and
# that and every CycloneDX SBOM go into one store. Each OTHER SBOM needs the
# name of the TOOL that wrote it, such as Syft. Run it with the experiment's Python
# on PATH: `just experiment-0001` does both.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
model=$1 out=$2 sbomnix=$3
shift 3
mkdir -p "$out"

py() { python3 -I "$here/$1" "${@:2}"; }

spec() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["specVersion"])' "$1"; }

py cdx_to_spdx3.py "$sbomnix" "$out/sbomnix.spdx3.jsonld" >&2
py to_nquads.py cyclonedx "$sbomnix" "$here/cyclonedx-context.jsonld" "sbomnix, CycloneDX $(spec "$sbomnix")" "$out/sbomnix.cdx.nq" >&2
py to_nquads.py spdx3 "$out/sbomnix.spdx3.jsonld" "$model/spdx-context.jsonld" "sbomnix, converted to SPDX 3.0.1" "$out/sbomnix.spdx3.nq" >&2

n=0
while [ $# -ge 2 ]; do
  n=$((n + 1))
  py to_nquads.py cyclonedx "$1" "$here/cyclonedx-context.jsonld" "$2, CycloneDX $(spec "$1")" "$out/other-$n.cdx.nq" >&2
  shift 2
done

py compare.py "$model/spdx-model.ttl" "$model/spdx-context.jsonld" "$out/sbomnix.spdx3.jsonld" \
  "$out"/*.nq \
  "$here/queries/normalise-purls.ru" \
  "$here/queries/packages-per-document.rq" \
  "$here/queries/package-join.rq" \
  "$here/queries/dependency-edges.rq" \
  "$here/queries/unaligned-terms.rq"
