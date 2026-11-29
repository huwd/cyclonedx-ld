"""Load N-Quads files into one store, and print SPARQL query results as Markdown.

Usage: python3 query.py QUERY.rq INPUT.nq...
"""

import sys

import pyoxigraph as ox


def main(query: str, *sources: str) -> None:
    store = ox.Store()
    for source in sources:
        with open(source, "rb") as f:
            store.load(f, ox.RdfFormat.N_QUADS)
    with open(query, encoding="utf-8") as f:
        results = store.query(f.read())
    names = [v.value for v in results.variables]
    print("| " + " | ".join(names) + " |")
    print("| " + " | ".join("---" for _ in names) + " |")
    for row in results:
        print("| " + " | ".join("" if row[n] is None else row[n].value for n in names) + " |")


if __name__ == "__main__":
    main(sys.argv[1], *sys.argv[2:])
