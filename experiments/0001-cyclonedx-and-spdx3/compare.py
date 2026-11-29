"""Validate the SPDX 3 document, load both documents into one store, and run the queries.

Usage: python3 compare.py SPDX-SHAPES.ttl SPDX-CONTEXT.jsonld DOCUMENT.spdx3.jsonld \
         DOCUMENT.nq... QUERY.ru... QUERY.rq...

Every .nq file is loaded into one store. Each .ru file is then run as a
SPARQL update, in order, and each .rq file as a query.

The SPDX 3 document is checked against SPDX's published 3.0.1 SHACL shapes,
so a pass means the converter's output is valid SPDX 3.0.1, not only valid
JSON-LD. The check reads the JSON-LD itself, not the N-Quads: Oxigraph stores
xsd:dateTimeStamp values as xsd:dateTime, which SPDX's shapes reject. Each
query's results are printed as a Markdown table.
"""

import json
import os
import sys

import pyoxigraph as ox
import pyshacl
import rdflib


def validate_spdx(shapes_path: str, context_path: str, jsonld_path: str) -> bool:
    with open(jsonld_path, encoding="utf-8") as f:
        doc = json.load(f)
    with open(context_path, encoding="utf-8") as f:
        doc["@context"] = json.load(f)["@context"]  # offline: no remote context
    graph = rdflib.Graph().parse(data=json.dumps(doc), format="json-ld")
    shapes = rdflib.Graph().parse(shapes_path, format="turtle")
    conforms, _, text = pyshacl.validate(graph, shacl_graph=shapes, ont_graph=shapes, inference="none")
    print(f"## SPDX 3.0.1 SHACL validation\n\n{'Conforms.' if conforms else 'Does not conform:'}\n")
    if not conforms:
        print("```text\n" + text.strip() + "\n```\n")
    return conforms


def short(term: object) -> str:
    if term is None:
        return ""
    if isinstance(term, ox.Literal):
        return term.value
    value = getattr(term, "value", str(term))
    for prefix, name in [
        ("https://spdx.org/rdf/3.0.1/terms/", "spdx:"),
        ("https://security-ld.invalid/cyclonedx#", "cdx:"),
    ]:
        value = value.replace(prefix, name)
    return value if len(value) <= 60 else value[:28] + "…" + value[-28:]


def run_query(store: ox.Store, path: str) -> None:
    with open(path, encoding="utf-8") as f:
        query = f.read()
    title = os.path.splitext(os.path.basename(path))[0]
    results = store.query(query)
    names = [v.value for v in results.variables]
    rows = [[short(row[n]) for n in names] for row in results]
    print(f"## {title}\n")
    print("| " + " | ".join(names) + " |")
    print("| " + " | ".join("---" for _ in names) + " |")
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print(f"\n{len(rows)} rows.\n")


def main(shapes: str, context: str, spdx_jsonld: str, *paths: str) -> None:
    conforms = validate_spdx(shapes, context, spdx_jsonld)
    store = ox.Store()
    for path in (p for p in paths if p.endswith(".nq")):
        with open(path, "rb") as f:
            store.load(f, ox.RdfFormat.N_QUADS)
    for path in (p for p in paths if p.endswith(".ru")):
        with open(path, encoding="utf-8") as f:
            store.update(f.read())
    for path in (p for p in paths if p.endswith(".rq")):
        run_query(store, path)
    sys.exit(0 if conforms else 1)


if __name__ == "__main__":
    main(*sys.argv[1:])
