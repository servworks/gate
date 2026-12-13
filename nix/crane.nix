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
  kanidmUiAssets = pkgs.runCommand "gate-kanidm-ui" { } ''
    mkdir -p "$out"
    for dir in "${rawVendorDir}"/*/kanidmd_core-*/static; do
      if [ -d "$dir" ]; then
        cp -rL "$dir"/. "$out"/
        break
      fi
    done
  '';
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
            kanidmd_core-*)
              cp -rL "$sub" "$out/$name/$subname"
              ;;
            kanidm_build_profiles-*)
              cp -rL "$sub" "$out/$name/$subname"
              chmod -R u+w "$out/$name/$subname"
              for prof in release_linux.toml developer.toml; do
                if [ -f "$out/$name/$subname/$prof" ]; then
                  sed -i "s|^server_ui_pkg_path = .*|server_ui_pkg_path = \"${kanidmUiAssets}\"|" "$out/$name/$subname/$prof"
                  sed -i 's|^server_ui_pkg_path_make_absolute = .*|server_ui_pkg_path_make_absolute = false|' "$out/$name/$subname/$prof"
                fi
              done
              ;;
            *)
              ln -s "$(readlink -f "$sub")" "$out/$name/$subname"
              ;;
          esac
        done
      else
        ln -s "$(readlink -f "$entry")" "$out/$name"
      fi
    done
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
      ln -s "${kanidmUiAssets}" "$out/share/gate/ui"
    '' + pkgs.lib.optionalString (pkgs.stdenv.hostPlatform == pkgs.stdenv.buildPlatform) ''
      installShellCompletion --cmd gate \
        --bash <($out/bin/gate gen-completions bash) \
        --zsh <($out/bin/gate gen-completions zsh) \
        --fish <($out/bin/gate gen-completions fish)
    '';
    meta.mainProgram = "gate";
  });
}
