{
  description = "Security checks shared by Avunu's projects";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      each = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      packagesFor = system: {
        security-scorecard =
          nixpkgs.legacyPackages.${system}.callPackage ./packages/security-scorecard.nix
            { };
      };
    in
    {
      packages = each packagesFor;

      checks = each (system: {
        security-scorecard = import ./checks/security-scorecard.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          scorecard = (packagesFor system).security-scorecard;
        };
      });

      lib.stigResults = import ./nixos/stig-results.nix;
      lib.containerResults = import ./nixos/container-results.nix;

      formatter = each (system: nixpkgs.legacyPackages.${system}.nixfmt-rs);
    };
}
