{
  description = "smolbento dev shell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.treefmt-nix.flakeModule ];
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      perSystem =
        { pkgs, ... }:
        {
          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              # rust
              cargo
              rustc
              clippy
              rustfmt
              rust-analyzer
              cargo-nextest
              cargo-insta
              cargo-deny

              # release
              rcodesign

              # kit signing (`bento kit sign/verify`, e2e)
              cosign

              # tasks
              just

              # pre-commit
              prek
              yamllint
              actionlint
              zizmor

              # scanning
              trivy
            ];
            env.RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
          };

          packages.default = pkgs.rustPlatform.buildRustPackage {
            pname = "smolbento";
            version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
            src = ./.;
            cargoLock = {
              lockFile = ./Cargo.lock;
              outputHashes = {
                # Temporary: smolvm crates from a tag on the smolvm fork until smolvm-credentials is on crates.io.
                "smolvm-credentials-1.45.0" = "sha256-Y24xeP4dpGCWLfYpeE98PdZcfiLAmIg3oaMYXWAof24=";
                "smolvm-protocol-1.45.0" = "sha256-Y24xeP4dpGCWLfYpeE98PdZcfiLAmIg3oaMYXWAof24=";
              };
            };
            # Some unit tests read host facts (memory, free ports) the build sandbox hides; CI runs them.
            doCheck = false;
            postInstall = ''
              for n in bento sbx; do ln -s smolbento $out/bin/$n; done
            '';
            meta.mainProgram = "bento";
          };

          treefmt = {
            projectRootFile = "flake.nix";
            programs.nixfmt.enable = true;
          };
        };
    };
}
