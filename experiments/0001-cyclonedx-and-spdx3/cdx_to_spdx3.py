"""Convert a CycloneDX JSON SBOM, 1.x or 2.0, into SPDX 3.0.1 JSON-LD.

No tool in Nixpkgs writes SPDX 3.0.1 for a Nix closure (see README.md), so
this stands in for one. It uses SPDX's own Python bindings for 3.0.1, which
are generated from the official model, so the output follows the published
3.0.1 vocabulary; `compare.py` checks it against SPDX's SHACL shapes.

It carries over only what both formats share and the experiment needs:
packages with name, version, purl and CPE, and dependency relationships.

Usage: python3 cdx_to_spdx3.py INPUT.cdx.json OUTPUT.spdx3.jsonld
"""

import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone

from spdx_python_model.bindings import v3_0_1 as spdx


def as_1x(bom: dict) -> dict:
    """Give a CycloneDX 2.0 document the 1.x shape the rest of this reads.

    2.0 lists components under inventories, names each inventory's root as
    its subject, uses refId for bom-ref, and can give a purl as an
    identifier claimed by a party instead of in the purl field.
    """
    if "inventories" not in bom:
        return bom

    def flat(c: dict) -> dict:
        c = dict(c)
        if "refId" in c:
            c["bom-ref"] = c.pop("refId")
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
        return c

    subjects = [flat(i["subject"]) for i in bom["inventories"] if "subject" in i]
    return {
        **bom,
        "metadata": {**bom.get("metadata", {}), **({"component": subjects[0]} if subjects else {})},
        "components": subjects[1:] + [flat(c) for i in bom["inventories"] for c in i.get("components", [])],
    }


def main(source: str, target: str) -> None:
    with open(source, encoding="utf-8") as f:
        bom = as_1x(json.load(f))

    # Every SPDX 3 element needs an IRI. ADR 0002 leaves the namespace open,
    # so this uses a URN derived from the CycloneDX serial number. It is
    # deliberately different from the CycloneDX adaptor's BOM-Link IRIs, so
    # that the comparison has to join the two documents on purls.
    serial = bom.get("serialNumber", f"urn:uuid:{uuid.uuid4()}").removeprefix("urn:uuid:")
    base = f"urn:spdx-experiment:{serial}"

    def element_id(bom_ref: str) -> str:
        return f"{base}#pkg-{hashlib.sha256(bom_ref.encode()).hexdigest()[:16]}"

    objects = spdx.SHACLObjectSet()

    tools = bom.get("metadata", {}).get("tools", [])
    tool_names = [t["name"] if isinstance(t, dict) else str(t) for t in tools]
    if isinstance(tools, dict):  # CycloneDX 1.5 and later nest tools in components
        tool_names = [t["name"] for t in tools.get("components", [])]

    # SPDX 3 separates the agent that created a document (createdBy) from the
    # tools it used (createdUsing).
    agent = objects.add(spdx.SoftwareAgent(_id=f"{base}#agent", name="security-ld experiment 0001"))
    tool = objects.add(spdx.Tool(_id=f"{base}#converter", name="cdx_to_spdx3.py"))
    creation = spdx.CreationInfo(
        specVersion="3.0.1",
        created=datetime.now(timezone.utc).replace(microsecond=0),
        createdBy=[agent],
        createdUsing=[tool],
        comment="Converted from CycloneDX "
        + bom.get("specVersion", "?")
        + (f", written by {', '.join(tool_names)}" if tool_names else ""),
    )
    agent.creationInfo = creation
    tool.creationInfo = creation

    packages: dict[str, spdx.software_Package] = {}
    root = bom.get("metadata", {}).get("component")
    for component in ([root] if root else []) + bom.get("components", []):
        ref = component.get("bom-ref") or component["name"]
        if ref in packages:
            continue
        pkg = spdx.software_Package(
            _id=element_id(ref),
            creationInfo=creation,
            name=component["name"],
        )
        if "version" in component:
            pkg.software_packageVersion = component["version"]
        if "purl" in component:
            pkg.software_packageUrl = component["purl"]
        if "cpe" in component:
            pkg.externalIdentifier.append(
                spdx.ExternalIdentifier(
                    externalIdentifierType=spdx.ExternalIdentifierType.cpe23,
                    identifier=component["cpe"],
                )
            )
        if component.get("type") == "library":
            pkg.software_primaryPurpose = spdx.software_SoftwarePurpose.library
        elif component.get("type") == "application":
            pkg.software_primaryPurpose = spdx.software_SoftwarePurpose.application
        packages[ref] = objects.add(pkg)

    relationships = 0
    for dep in bom.get("dependencies", []):
        targets = [packages[r] for r in dep.get("dependsOn", []) if r in packages]
        if dep["ref"] not in packages or not targets:
            continue
        relationships += 1
        objects.add(
            spdx.Relationship(
                _id=f"{base}#rel-{relationships}",
                creationInfo=creation,
                from_=packages[dep["ref"]],
                to=targets,
                relationshipType=spdx.RelationshipType.dependsOn,
            )
        )

    sbom = spdx.software_Sbom(
        _id=f"{base}#sbom",
        creationInfo=creation,
        software_sbomType=[spdx.software_SbomType.build],
        rootElement=[packages[root.get("bom-ref") or root["name"]]] if root else [],
        element=[o for o in objects.foreach() if isinstance(o, spdx.Element)],
    )
    objects.add(sbom)
    objects.add(
        spdx.SpdxDocument(
            _id=f"{base}#document",
            creationInfo=creation,
            rootElement=[sbom],
            element=[sbom],
            profileConformance=[
                spdx.ProfileIdentifierType.core,
                spdx.ProfileIdentifierType.software,
            ],
        )
    )

    with open(target, "wb") as f:
        spdx.JSONLDSerializer(indent=2).write(objects, f)
    print(f"{target}: {len(packages)} packages, {relationships} dependency relationships")


if __name__ == "__main__":
    main(*sys.argv[1:3])
