{
  description = "alertmanager-discord";

  # Inputs are tack pins (.tack/pins.toml); `tack update` moves them.
  outputs =
    { self, ... }@args:
    let
      inputs = (import ./.tack) { overrides = args.tackOverrides or { }; };
      inherit (inputs) nixpkgs flake-utils kranix;
      kn = kranix.lib;
      common = pkgs: {
        inherit pkgs;
        root = ./.;
        pname = "alertmanager-discord";
        version = "0.0.1";
        vendorHash = "sha256-gAKtfNMQoW4O6p00EIwathqrLCbeNxLruoHTtpzj5f8=";
        # go.dev's newest Go; nixpkgs lags it.
        goSource = inputs.go;
      };
    in
    {
      overlays.default = final: _prev: {
        alertmanager-discord = kn.goBuild (common final);
      };
    }
    # eachDefaultSystem still lists x86_64-darwin, which nixpkgs 26.11 dropped:
    # evaluating any output for it throws.
    // flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ self.overlays.default ];
        };
        common' = common pkgs;
        tools = kn.goDevTools common';
      in
      {
        packages.default = pkgs.alertmanager-discord;
        formatter = kn.formatter common';
        checks = {
          build = pkgs.alertmanager-discord;
          gotest = kn.goTest common';
          golangci-lint = kn.goLint common';
          formatting = kn.goFormat common';
        };
        devShells.default = pkgs.mkShell {
          packages = [
            tools.go
            tools.golangci-lint
            tools.gopls
            tools.gotools
            pkgs.gotestsum
          ];
          shellHook = ''
            # Never fetch a toolchain: a go.mod ahead of the pinned Go must be a
            # loud error, not a silent download from go.dev outside the store.
            export GOTOOLCHAIN=local
          '';
        };
      }
    );
}
