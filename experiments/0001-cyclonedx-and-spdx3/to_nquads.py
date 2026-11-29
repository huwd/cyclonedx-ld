"""Turn a CycloneDX JSON SBOM, or an SPDX 3.0.1 JSON-LD document, into N-Quads.

Each document goes into its own named graph, so a store holding many
documents can still say which one each statement came from.

CycloneDX 1.4 to 1.7, and 2.0 from its development branch (the adaptor, in
two steps):

1. Rewrite every bom-ref (refId in 2.0) into a BOM-Link IRI, urn:cdx:SERIAL/VERSION#REF,
   with the ref percent-encoded. A JSON-LD context can only map keys to
   terms, so it can't build these IRIs itself. Each component's dependsOn
   list moves onto the component, so that dependencies become direct
   statements between components. CycloneDX 2.0 lists components under
   inventories, under each inventory's subject, and can record a purl as an identifier claimed by a party
   rather than in the purl field, so both are flattened into the 1.x shape.
2. Apply cyclonedx-context.jsonld, which reuses SPDX 3 terms for names,
   versions and purls, and puts everything else in a placeholder namespace.

SPDX 3.0.1 needs no adaptor: the document is already JSON-LD. Its remote
context is replaced with a local copy, so loading works offline.

Usage:
  python3 to_nquads.py cyclonedx INPUT.cdx.json CONTEXT.jsonld LABEL OUTPUT.nq
  python3 to_nquads.py spdx3 INPUT.spdx3.jsonld SPDX-CONTEXT.jsonld LABEL OUTPUT.nq

LABEL names the document in query results, such as "sbomnix, CycloneDX 1.4".
"""

import json
import sys
import urllib.parse

import pyoxigraph as ox

SPDX_CONTEXT_URL = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
RDFS_LABEL = ox.NamedNode("http://www.w3.org/2000/01/rdf-schema#label")


def bom_link(serial: str, version: int, ref: str | None = None) -> str:
    base = f"urn:cdx:{serial.removeprefix('urn:uuid:')}/{version}"
    return base if ref is None else f"{base}#{urllib.parse.quote(ref, safe='')}"


def adapt_cyclonedx(bom: dict, context: dict) -> tuple[dict, str]:
    serial, version = bom["serialNumber"], bom.get("version", 1)
    link = lambda ref: bom_link(serial, version, ref)  # noqa: E731

    depends = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}

    def adapt(component: dict) -> dict:
        c = dict(component)
        ref = c.pop("refId", None) or c.get("bom-ref")
        if not c.get("purl"):
            c.pop("purl", None)
            claimed = [
                i["value"]
                for party in c.get("identifiers", [])
                for i in party.get("identities", [])
                if i.get("scheme") == "purl"
            ]
            if claimed:
                c["purl"] = claimed[0]
        if ref:
            c["bom-ref"] = link(ref)
            if depends.get(ref):
                c["dependsOn"] = [link(r) for r in depends[ref]]
        c.pop("components", None)  # nested components aren't produced by sbomnix
        return c

    doc = {k: v for k, v in bom.items() if k not in ("dependencies", "version", "$schema")}
    doc["@context"] = context["@context"]
    doc["bomLink"] = bom_link(serial, version)
    doc["bomVersion"] = version
    if "metadata" in doc and "component" in doc["metadata"]:
        doc["metadata"] = {**doc["metadata"], "component": adapt(doc["metadata"]["component"])}
    # In 2.0, each inventory names what it describes as its subject, where 1.x
    # used metadata.component.
    components = bom.get("components", []) + [
        c
        for inventory in bom.get("inventories", [])
        for c in ([inventory["subject"]] if "subject" in inventory else []) + inventory.get("components", [])
    ]
    doc.pop("inventories", None)
    doc["components"] = [adapt(c) for c in components]
    return doc, doc["bomLink"]


def adapt_spdx3(doc: dict, context: dict) -> tuple[dict, str]:
    if doc.get("@context") != SPDX_CONTEXT_URL:
        raise SystemExit(f"expected the SPDX 3.0.1 context, found {doc.get('@context')!r}")
    document = next(o for o in doc["@graph"] if o.get("type") == "SpdxDocument")
    return {**doc, "@context": context["@context"]}, document["spdxId"]


def main(kind: str, source: str, context_path: str, label: str, target: str) -> None:
    with open(source, encoding="utf-8") as f:
        data = json.load(f)
    with open(context_path, encoding="utf-8") as f:
        context = json.load(f)

    doc, graph = {"cyclonedx": adapt_cyclonedx, "spdx3": adapt_spdx3}[kind](data, context)

    store = ox.Store()
    store.load(json.dumps(doc).encode(), ox.RdfFormat.JSON_LD, to_graph=ox.NamedNode(graph))
    store.add(ox.Quad(ox.NamedNode(graph), RDFS_LABEL, ox.Literal(label), ox.NamedNode(graph)))
    with open(target, "wb") as f:
        store.dump(f, ox.RdfFormat.N_QUADS)
    print(f"{target}: {len(store)} quads in graph <{graph}>")


if __name__ == "__main__":
    main(*sys.argv[1:6])
