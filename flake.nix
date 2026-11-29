{
  description = "Linked-data vocabulary and format adaptors for a security graph";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # The unreleased CycloneDX 2.0 schemas. flake.lock pins the commit;
    # `nix flake update cyclonedx-spec` moves to the branch's latest (ADR 0001).
    cyclonedx-spec = {
      url = "github:CycloneDX/specification/2.0-dev";
      flake = false;
    };

    # SPDX 3.0.1's JSON-LD context and SHACL shapes, for experiment 0001.
    # They are published files, so flake.lock pins them by hash.
    spdx-context = {
      url = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
      flake = false;
    };
    spdx-shapes = {
      url = "https://spdx.org/rdf/3.0.1/spdx-model.ttl";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      cyclonedx-spec,
      spdx-context,
      spdx-shapes,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: {
        # The pinned 2.0 JSON Schemas: the main schema, the API schema and
        # their modules. `just schemas` prints the path.
        schemas = pkgs.runCommand "cyclonedx-2.0-schemas" { } ''
          cp -r ${cyclonedx-spec}/schema/2.0 $out
        '';

        # SPDX 3.0.1's context and shapes in one folder. `just experiment-0001`
        # reads them from here, so the experiment runs offline.
        spdx-model = pkgs.runCommand "spdx-3.0.1-model" { } ''
          mkdir $out
          cp ${spdx-context} $out/spdx-context.jsonld
          cp ${spdx-shapes} $out/spdx-model.ttl
        '';

        # Python for experiment 0001: SPDX's 3.0.1 bindings, Oxigraph and pySHACL.
        experiment-python = pkgs.python3.withPackages (ps: [
          ps.spdx-python-model
          ps.pyoxigraph
          ps.pyshacl
          ps.rdflib
          ps.univers
          ps.pyyaml
        ]);
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.just
            pkgs.nixfmt
            pkgs.markdownlint-cli2
            pkgs.reuse
            pkgs.check-jsonschema
            self.packages.${pkgs.stdenv.hostPlatform.system}.experiment-python
          ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
