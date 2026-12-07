{
  description = "PeerBay, local-first peer-to-peer connectivity for Android, Linux, and Windows";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    crane.url = "github:ipetkov/crane";
    flake-utils.url = "github:numtide/flake-utils";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      flake-utils,
      fenix,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          config.allowUnfree = true;
        };
        fenixPkgs = fenix.packages.${system};
        rustToolchain = fenixPkgs.combine [
          (fenixPkgs.fromToolchainFile {
            dir = ./.;
            sha256 = "sha256-W3A3rtdDaQW5yOvFr5JVTfngRUCKKUqPCPIW/3aH0nM=";
          })
          fenixPkgs.targets.aarch64-linux-android.stable.rust-std
          fenixPkgs.targets.x86_64-linux-android.stable.rust-std
        ];
        craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;

        peerbayManifest = fromTOML (builtins.readFile ./src/Cargo.toml);
        pname = peerbayManifest.package.name;
        version = peerbayManifest.package.version;
        src = ./.;

        gpuiLinuxLibraries = with pkgs; [
          fontconfig
          freetype
          libdrm
          libgbm
          libglvnd
          libxcb
          libxkbcommon
          vulkan-headers
          vulkan-loader
          wayland
          wayland-protocols
          libx11
          libxcursor
          libxext
          libxi
          libxrandr
        ];

        commonArgs = {
          inherit pname version src;
          nativeBuildInputs = [
            pkgs.pkg-config
            pkgs.wayland-scanner
          ];
          buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux gpuiLinuxLibraries;
        };
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        peerbay = craneLib.buildPackage (
          commonArgs
          // {
            inherit cargoArtifacts;
            cargoExtraArgs = "-p peerbay";
          }
        );

        androidNdkVersion = "29.0.14206865";
        androidenv = pkgs.callPackage "${pkgs.path}/pkgs/development/mobile/androidenv" {
          licenseAccepted = true;
        };
        androidComposition = androidenv.composeAndroidPackages {
          platformVersions = [ "36" "37.0" ];
          buildToolsVersions = [ "36.0.0" ];
          includeNDK = true;
          ndkVersion = androidNdkVersion;
          includeCmake = false;
          includeEmulator = false;
          includeSources = false;
          includeSystemImages = false;
        };
        androidSdk = androidComposition.androidsdk;
        androidPlatformTools = androidComposition.platform-tools;
        androidJdk = pkgs.jdk25;
        androidSdkRoot = "${androidSdk}/libexec/android-sdk";
        androidNdkRoot = "${androidSdkRoot}/ndk/${androidNdkVersion}";
      in
      {
        packages = {
          inherit peerbay;
          default = peerbay;
        };

        checks = {
          inherit peerbay;

          clippy = craneLib.cargoClippy (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--all-targets -- -D warnings";
            }
          );

          fmt = craneLib.cargoFmt commonArgs;
        };

        devShells.default = craneLib.devShell {
          checks = self.checks.${system};
          packages = [
            androidSdk
            androidPlatformTools
            androidJdk
          ];
          JAVA_HOME = androidJdk.home;
          ANDROID_HOME = androidSdkRoot;
          ANDROID_SDK_ROOT = androidSdkRoot;
          ANDROID_NDK_HOME = androidNdkRoot;
          ANDROID_NDK_ROOT = androidNdkRoot;
        };
      }
    );
}
