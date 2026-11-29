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
  };

  outputs =
    {
      self,
      nixpkgs,
      cyclonedx-spec,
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
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.just
            pkgs.nixfmt
            pkgs.markdownlint-cli2
            pkgs.reuse
            pkgs.check-jsonschema
            (pkgs.python3.withPackages (ps: [
              ps.rdflib
              ps.pyshacl
            ]))
          ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
