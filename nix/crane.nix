{ pkgs, craneLib, root ? ./.., extra ? { } }:
let
  src = pkgs.lib.cleanSourceWith {
    src = root;
    filter = path: type:
      (craneLib.filterCargoSources path type)
      || pkgs.lib.hasSuffix ".sql" path
      || pkgs.lib.hasSuffix ".toml" path;
  };
  rawVendorDir = craneLib.vendorCargoDeps {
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
  # Resolve Askama's compile-time includes inside the vendor tree.
  cargoVendorDir = pkgs.runCommand "gate-vendor-cargo-deps" { } ''
    mkdir -p "$out"
    for entry in "${rawVendorDir}"/*; do
      name=$(basename "$entry")
      if [ "$name" = "config.toml" ]; then
        sed "s|${rawVendorDir}|$out|g" "$entry" > "$out/config.toml"
      elif [ -d "$entry" ] && ls "$entry"/kanidmd_core-* >/dev/null 2>&1; then
        mkdir -p "$out/$name"
        for sub in "$entry"/*; do
          subname=$(basename "$sub")
          case "$subname" in
            kanidmd_core-*) cp -rL "$sub" "$out/$name/$subname" ;;
            *) ln -s "$(readlink -f "$sub")" "$out/$name/$subname" ;;
          esac
        done
      else
        ln -s "$(readlink -f "$entry")" "$out/$name"
      fi
    done
    test -f "$out"/*/kanidmd_core-*/askama.toml
  '';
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
        --bash <($out/bin/gate system completions bash) \
        --zsh <($out/bin/gate system completions zsh) \
        --fish <($out/bin/gate system completions fish)
    '';
    meta.mainProgram = "gate";
  });
}
