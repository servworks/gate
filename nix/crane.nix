{ pkgs, craneLib, root ? ./.., extra ? { } }:
let
  src = pkgs.lib.cleanSourceWith {
    src = root;
    filter = path: type:
      (craneLib.filterCargoSources path type)
      || pkgs.lib.hasSuffix ".sql" path
      || pkgs.lib.hasSuffix ".toml" path;
  };
  cargoVendorDir = craneLib.vendorCargoDeps {
    inherit src;
    overrideVendorGitCheckout = _ps: drv:
      drv.overrideAttrs (old: {
        preInstall = (old.preInstall or "") + ''
          if [ -f libs/profiles/release_linux.toml ]; then
            sed -i 's|^cpu_flags = .*|cpu_flags = "none"|' libs/profiles/release_linux.toml
            sed -i 's|^cpu_flags = .*|cpu_flags = "none"|' libs/profiles/developer.toml
          fi
        '';
      });
  };
  nativeBuildInputs = [
    pkgs.buildPackages.pkg-config
    pkgs.buildPackages.cmake
    pkgs.installShellFiles
  ];
  buildInputs = [ ];
  common = {
    inherit src cargoVendorDir nativeBuildInputs buildInputs;
    pname = "gate";
    version = (builtins.fromTOML (builtins.readFile (root + "/Cargo.toml"))).package.version;
    strictDeps = true;
    installCargoArtifactsMode = "use-zstd";
    cargoExtraArgs = "-p gate";
    KANIDM_BUILD_PROFILE = "release_linux";
  } // extra;
  cargoArtifacts = craneLib.buildDepsOnly common;
in {
  package = craneLib.buildPackage (common // {
    inherit cargoArtifacts;
    doCheck = false;
    postInstall = ''
      mkdir -p "$out/share/gate"
      touch "$out/share/gate/browser-api-v1"
    '' + pkgs.lib.optionalString (pkgs.stdenv.hostPlatform == pkgs.stdenv.buildPlatform) ''
      installShellCompletion --cmd gate \
        --bash <($out/bin/gate gen-completions bash) \
        --zsh <($out/bin/gate gen-completions zsh) \
        --fish <($out/bin/gate gen-completions fish)
    '';
    meta.mainProgram = "gate";
  });
}
