{ pkgs, craneLib, extra ? { } }:
let
  src = pkgs.lib.cleanSourceWith {
    src = ../.;
    filter = path: type:
      (craneLib.filterCargoSources path type)
      || pkgs.lib.hasSuffix ".sql" path
      || pkgs.lib.hasSuffix ".toml" path;
  };
  nativeBuildInputs = [
    pkgs.buildPackages.pkg-config
    pkgs.installShellFiles
    pkgs.buildPackages.cmake
  ];
  buildInputs = [ ];
  common = {
    inherit src nativeBuildInputs buildInputs;
    pname = "warp";
    version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).package.version;
    strictDeps = true;
    installCargoArtifactsMode = "use-zstd";
  } // extra;
  cargoArtifacts = craneLib.buildDepsOnly common;
in {
  package = craneLib.buildPackage (common // {
    inherit cargoArtifacts;
    doCheck = false;
    postInstall = pkgs.lib.optionalString (pkgs.stdenv.hostPlatform == pkgs.stdenv.buildPlatform) ''
      installShellCompletion --cmd warp \
        --bash <($out/bin/warp system completions bash) \
        --zsh <($out/bin/warp system completions zsh) \
        --fish <($out/bin/warp system completions fish)
    '';
    meta.mainProgram = "warp";
  });
}
