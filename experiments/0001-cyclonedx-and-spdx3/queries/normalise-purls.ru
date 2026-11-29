# Record each purl without its qualifiers and subpath, so packages can be
# matched across tools that qualify purls differently. Syft writes
# pkg:nix/glibc@2.44-57?outputhash=..., where sbomnix writes
# pkg:nix/glibc@2.44-57.
#
# The results go into their own graph, so a derived statement is never
# mistaken for something a tool said. The term is a placeholder for this
# project's own vocabulary.
PREFIX spdxsw: <https://spdx.org/rdf/3.0.1/terms/Software/>
PREFIX sld: <https://security-ld.invalid/vocab#>
INSERT { GRAPH <urn:security-ld:derived:purl-normalisation> { ?package sld:purlWithoutQualifiers ?base } }
WHERE {
  GRAPH ?document { ?package spdxsw:packageUrl ?purl }
  BIND(STR(?purl) AS ?full)
  BIND(IF(CONTAINS(?full, "?"), STRBEFORE(?full, "?"), ?full) AS ?noQuery)
  BIND(IF(CONTAINS(?noQuery, "#"), STRBEFORE(?noQuery, "#"), ?noQuery) AS ?base)
}
