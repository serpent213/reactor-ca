{
  description = "ReactorCA - A Go-based CLI tool for managing private PKI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        version = "1.0.0-rc.2";
        # A flake can't see git tags, so append the commit as semver build
        # metadata instead of the justfile's tag-dependent -unstable suffix.
        rev = self.shortRev or self.dirtyShortRev or "unknown";
      in
      {
        packages = {
          reactor-ca = pkgs.buildGoModule {
            pname = "reactor-ca";
            inherit version;
            src = ./.;

            vendorHash = "sha256-5KZ9wXpgz7l8478IUtLRmaXGFUyrn/lZjgmSw4V29jg=";

            ldflags = [
              "-s"
              "-w"
              "-X main.version=${version}+${rev}"
            ];

            preBuild = ''
              go generate ./...
            '';

            subPackages = [ "cmd/ca" ];

            meta = with pkgs.lib; {
              description = "Go-based CLI tool for managing private PKI for homelab and small business environments";
              homepage = "https://github.com/serpent213/reactor-ca";
              license = licenses.bsd2;
              maintainers = [ ];
              platforms = platforms.all;
              mainProgram = "ca";
            };
          };

          default = self.packages.${system}.reactor-ca;
        };
      }
    );
}
