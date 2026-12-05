{
  description = "VaultConnect - a lightweight browser extension for Vaultwarden";

  # Consumers should pin it to their own nixpkgs:
  #   inputs.vaultconnect.inputs.nixpkgs.follows = "nixpkgs";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      manifest = nixpkgs.lib.importJSON ./manifest.json;
      version = manifest.version;
      extid = manifest.browser_specific_settings.gecko.id;

      # The extension itself. Keep this list minimal: tests, docs and .git must
      # not influence the package hash.
      extensionFiles = [
        ./manifest.json
        ./managed-schema.json
        ./_locales
        ./icons
        ./src
        ./vendor
        ./LICENSE
        ./tools/build.mjs
      ];

      perSystem =
        pkgs:
        let
          lib = pkgs.lib;

          extensionSrc = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions extensionFiles;
          };

          # Unit tests and the build script need the rest of the tree as well.
          testSrc = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions (
              extensionFiles
              ++ [
                ./package.json
                ./tests
                ./tools
              ]
            );
          };

          vaultconnect-xpi = pkgs.stdenvNoCC.mkDerivation {
            pname = "vaultconnect-xpi";
            inherit version;
            src = extensionSrc;

            nativeBuildInputs = [ pkgs.nodejs_24 ];

            dontConfigure = true;

            buildPhase = ''
              runHook preBuild
              node tools/build.mjs
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              install -Dm644 dist/vaultconnect-${version}-firefox.xpi $out/vaultconnect.xpi
              # Layout expected by home-manager's profiles.<name>.extensions.packages.
              install -Dm644 dist/vaultconnect-${version}-firefox.xpi \
                $out/share/mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/${extid}.xpi
              runHook postInstall
            '';

            passthru = {
              inherit extid;
              # home-manager reads `addonId` when checking extension permissions.
              addonId = extid;
            };

            meta = {
              description = "VaultConnect browser extension (Firefox/LibreWolf XPI)";
              homepage = "https://github.com/mrwiora/vaultconnect";
              license = lib.licenses.agpl3Plus;
              platforms = lib.platforms.all;
            };
          };

          vaultconnect-chrome = pkgs.stdenvNoCC.mkDerivation {
            pname = "vaultconnect-chrome";
            inherit version;
            src = extensionSrc;

            nativeBuildInputs = [ pkgs.nodejs_24 ];

            dontConfigure = true;

            buildPhase = ''
              runHook preBuild
              node tools/build.mjs
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              install -Dm644 dist/vaultconnect-${version}-chrome.zip $out/vaultconnect.zip
              runHook postInstall
            '';

            meta = {
              description = "VaultConnect browser extension (Chrome Web Store zip)";
              homepage = "https://github.com/mrwiora/vaultconnect";
              license = lib.licenses.agpl3Plus;
              platforms = lib.platforms.all;
            };
          };
        in
        {
          packages = {
            inherit vaultconnect-xpi vaultconnect-chrome;
            default = vaultconnect-xpi;
          };

          checks = {
            # The Firefox package must not contain Chrome-only keys or files.
            xpi =
              pkgs.runCommand "vaultconnect-xpi-check"
                {
                  nativeBuildInputs = [
                    pkgs.jq
                    pkgs.unzip
                  ];
                }
                ''
                  xpi=${vaultconnect-xpi}/vaultconnect.xpi

                  unzip -p "$xpi" manifest.json > manifest.json
                  jq -e --arg v "${version}" --arg id "${extid}" '
                    .version == $v
                    and .browser_specific_settings.gecko.id == $id
                    and .storage.managed_schema == "managed-schema.json"
                    and (.minimum_chrome_version == null)
                    and (.background.service_worker == null)
                    and ([.permissions[] | select(. == "offscreen")] | length == 0)
                  ' manifest.json

                  unzip -Z1 "$xpi" | grep -qx 'src/bg/main.js'
                  unzip -Z1 "$xpi" | grep -qx 'managed-schema.json'
                  unzip -Z1 "$xpi" | grep -qx '_locales/en/messages.json'
                  unzip -Z1 "$xpi" | grep -q '^vendor/hash-wasm/argon2.umd.min.js$'
                  if unzip -Z1 "$xpi" | grep -q '^src/offscreen/'; then
                    echo "Chrome-only src/offscreen leaked into the XPI" >&2
                    exit 1
                  fi

                  touch $out
                '';

            # And the Chrome package must not contain Firefox-only keys.
            chrome =
              pkgs.runCommand "vaultconnect-chrome-check"
                {
                  nativeBuildInputs = [
                    pkgs.jq
                    pkgs.unzip
                  ];
                }
                ''
                  zip=${vaultconnect-chrome}/vaultconnect.zip

                  unzip -p "$zip" manifest.json > manifest.json
                  jq -e '
                    .minimum_chrome_version != null
                    and (.browser_specific_settings == null)
                    and ([.permissions[] | select(. == "offscreen")] | length == 1)
                  ' manifest.json

                  unzip -Z1 "$zip" | grep -q '^src/offscreen/'

                  touch $out
                '';

            unit = pkgs.runCommand "vaultconnect-unit-tests" { nativeBuildInputs = [ pkgs.nodejs_24 ]; } ''
              cp -r ${testSrc}/. .
              chmod -R u+w .

              export HOME="$TMPDIR"
              # Node 24 no longer accepts a bare directory here; the project's
              # `npm test` script still uses `node --test tests/`.
              node --test tests/*.test.mjs

              touch $out
            '';
          };

          formatter = pkgs.nixfmt;
        };
    in
    {
      packages = forAllSystems (pkgs: (perSystem pkgs).packages);
      checks = forAllSystems (pkgs: (perSystem pkgs).checks);
      formatter = forAllSystems (pkgs: (perSystem pkgs).formatter);

      # Installs the extension into home-manager managed LibreWolf profiles and,
      # optionally, writes managed settings (chrome.storage.managed) for it.
      homeModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.vaultconnect;
          defaultPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.vaultconnect-xpi;
        in
        {
          options.vaultconnect = {
            install = lib.mkEnableOption "the VaultConnect extension for LibreWolf";

            package = lib.mkOption {
              type = lib.types.package;
              default = defaultPackage;
              defaultText = lib.literalExpression "self.packages.\${pkgs.stdenv.hostPlatform.system}.vaultconnect-xpi";
              description = ''
                XPI package to install. Override with a signed build when
                allowUnsigned is false.
              '';
            };

            allowUnsigned = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = ''
                Disable the browser's add-on signature requirement so the unsigned
                XPI from this flake loads. This applies to the whole browser, not
                only VaultConnect; prefer a signed XPI for shared or production use.
              '';
            };

            managed = lib.mkOption {
              type = lib.types.nullOr (
                lib.types.submodule {
                  options = {
                    server = lib.mkOption {
                      type = lib.types.nullOr lib.types.str;
                      default = null;
                      description = "Vaultwarden server for new logins.";
                    };
                    email = lib.mkOption {
                      type = lib.types.nullOr lib.types.str;
                      default = null;
                      description = "Default email shown in the login form.";
                    };
                    lockMinutes = lib.mkOption {
                      type = lib.types.nullOr (lib.types.ints.between 0 1440);
                      default = null;
                      description = "Auto-lock after this many minutes without activity (0 = only on browser restart).";
                    };
                    clipboardSeconds = lib.mkOption {
                      type = lib.types.nullOr (lib.types.ints.between 0 3600);
                      default = null;
                      description = "Clear copied values after this many seconds (0 = never).";
                    };
                    liveSync = lib.mkOption {
                      type = lib.types.nullOr lib.types.bool;
                      default = null;
                      description = "Keep the vault in sync while unlocked.";
                    };
                    debugLog = lib.mkOption {
                      type = lib.types.nullOr lib.types.bool;
                      default = null;
                      description = "Record background communication (never secrets).";
                    };
                    preferKeyUnlock = lib.mkOption {
                      type = lib.types.nullOr lib.types.bool;
                      default = null;
                      description = "Ask for a security key before the master password.";
                    };
                    unlockOnStartup = lib.mkOption {
                      type = lib.types.nullOr lib.types.bool;
                      default = null;
                      description = "Open the unlock prompt when the browser starts.";
                    };
                    blockedHosts = lib.mkOption {
                      type = lib.types.nullOr (lib.types.listOf lib.types.str);
                      default = null;
                      description = "Hosts without on-page features (merged with the user's own list).";
                    };
                  };
                }
              );
              default = null;
              description = ''
                Managed settings written for the extension. Changes need a LibreWolf
                restart (Firefox reads managed storage at start-up). Requires
                vaultconnect.install = true.
              '';
            };

            profiles = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ "default" ];
              description = "LibreWolf profiles that receive the VaultConnect extension.";
            };
          };

          config = lib.mkMerge [
            {
              assertions = [
                {
                  assertion = cfg.managed == null || cfg.install;
                  message = "vaultconnect.managed requires vaultconnect.install = true.";
                }
              ];
            }

            (lib.mkIf cfg.install {
              assertions = [
                {
                  assertion = config.programs.librewolf.enable;
                  message = "vaultconnect.install requires programs.librewolf.enable = true (it manages LibreWolf profiles).";
                }
              ];

              # Profile-scope extensions need sideloading enabled; signature checks
              # only have to be off while the XPI is unsigned.
              programs.librewolf.settings = lib.mkMerge [
                (
                  if !cfg.allowUnsigned && cfg.package.drvPath == defaultPackage.drvPath then
                    lib.warn
                      "VaultConnect: allowUnsigned = false but the default XPI is unsigned; set allowUnsigned = true or provide a signed vaultconnect.package."
                      { "extensions.autoDisableScopes" = 0; }
                  else
                    { "extensions.autoDisableScopes" = 0; }
                )
                (lib.mkIf cfg.allowUnsigned (
                  lib.warn
                    "VaultConnect: allowUnsigned = true disables add-on signature checks for the whole LibreWolf profile; prefer a signed XPI."
                    {
                      "xpinstall.signatures.required" = false;
                    }
                ))
              ];

              programs.librewolf.profiles = lib.genAttrs cfg.profiles (_: {
                extensions.packages = [ cfg.package ];
              });
            })

            (lib.mkIf (cfg.install && cfg.managed != null) (
              let
                data = lib.filterAttrs (_: value: value != null) cfg.managed;
                # Per-user managed-storage manifest: works with a system-wide LibreWolf
                # (programs.librewolf.package = null). LibreWolf reads native manifests
                # from its own directories, not Firefox's ~/.mozilla.
                manifestPath =
                  if pkgs.stdenv.hostPlatform.isDarwin then
                    "Library/Application Support/LibreWolf/ManagedStorage/${extid}.json"
                  else
                    ".librewolf/managed-storage/${extid}.json";
              in
              {
                home.file.${manifestPath}.text = builtins.toJSON {
                  name = extid;
                  description = "VaultConnect managed settings";
                  type = "storage";
                  data = data;
                };

                # The enforced variant when Home Manager wraps LibreWolf itself; the
                # 3rdparty policy wins over the per-user manifest. Ignored with
                # programs.librewolf.package = null.
                programs.librewolf.policies."3rdparty" = {
                  Extensions = {
                    ${extid} = data;
                  };
                };
              }
            ))
          ];
        };
    };
}
