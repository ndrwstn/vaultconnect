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
              # Home Manager reads this when validating profile extensions.
              mozPermissions = manifest.permissions;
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

                  # The listing in a file: `unzip | grep -q` fails with SIGPIPE under pipefail.
                  unzip -Z1 "$xpi" > files
                  grep -qx 'src/bg/main.js' files
                  grep -qx 'managed-schema.json' files
                  grep -qx '_locales/en/messages.json' files
                  grep -q '^vendor/hash-wasm/argon2.umd.min.js$' files
                  if grep -q '^src/offscreen/' files; then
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

                  unzip -Z1 "$zip" > files
                  grep -q '^src/offscreen/' files

                  touch $out
                '';

            unit = pkgs.runCommand "vaultconnect-unit-tests" { nativeBuildInputs = [ pkgs.nodejs_24 ]; } ''
              cp -r ${testSrc}/. .
              chmod -R u+w .

              export HOME="$TMPDIR"
              # Same as `npm test`: node's default discovery finds tests/*.test.mjs.
              node --test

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

      # Installs the extension into home-manager managed Firefox-family profiles
      # (Firefox, LibreWolf or Floorp) and, optionally, writes managed settings
      # (chrome.storage.managed) for them.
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
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;

          # Each supported browser carries the Home Manager option path and the
          # per-user managed-storage directory its Gecko build reads.
          targets = {
            firefox = {
              optionPath = [
                "programs"
                "firefox"
              ];
              managedStorageDir =
                if isDarwin then
                  "Library/Application Support/Mozilla/ManagedStorage"
                else
                  ".mozilla/managed-storage";
            };
            librewolf = {
              optionPath = [
                "programs"
                "librewolf"
              ];
              managedStorageDir =
                if isDarwin then
                  "Library/Application Support/LibreWolf/ManagedStorage"
                else
                  ".librewolf/managed-storage";
              globalSettings = true;
            };
            floorp = {
              optionPath = [
                "programs"
                "floorp"
              ];
              managedStorageDir =
                if isDarwin then "Library/Application Support/Floorp/ManagedStorage" else ".floorp/managed-storage";
            };
          };

          browserNames = builtins.attrNames targets;
          browserExists = name: browserConfig name != { };
          browserConfig = name: lib.attrByPath targets.${name}.optionPath { } config;
          browserEnabled = name: (browserConfig name).enable or false;
          selectedBrowsers =
            if cfg.browsers != [ ] then cfg.browsers else builtins.filter browserEnabled browserNames;

          # Home Manager wraps a browser (and applies policies) only when it
          # installs the package itself.
          wrapped =
            name:
            let
              package = (browserConfig name).package or null;
            in
            package != null;
          methodFor =
            name:
            if cfg.installMethod != "auto" then
              cfg.installMethod
            else if wrapped name then
              "policy"
            else
              "profile";
          hasGlobalSettings = name: targets.${name}.globalSettings or false;

          managedData =
            if cfg.managed == null then { } else lib.filterAttrs (_: value: value != null) cfg.managed;
          managedManifest = builtins.toJSON {
            name = extid;
            description = "VaultConnect managed settings";
            type = "storage";
            data = managedData;
          };

          targetConfig =
            name:
            let
              target = targets.${name};
              optionPath = target.optionPath;
              method = methodFor name;
              globalSettings = hasGlobalSettings name;
              profileSettings =
                lib.optionalAttrs (method == "profile" && !globalSettings) {
                  "extensions.autoDisableScopes" = 14;
                }
                // lib.optionalAttrs (cfg.allowUnsigned && method == "profile" && !globalSettings) {
                  "xpinstall.signatures.required" = false;
                };
            in
            lib.mkIf (cfg.install && builtins.elem name selectedBrowsers && browserExists name) (
              lib.mkMerge (
                [
                  (lib.mkIf (method == "policy") (
                    lib.setAttrByPath
                      (
                        optionPath
                        ++ [
                          "policies"
                          "ExtensionSettings"
                          extid
                        ]
                      )
                      {
                        installation_mode = "force_installed";
                        install_url = "file://${cfg.package}/vaultconnect.xpi";
                      }
                  ))

                  # Firefox/Floorp have no top-level settings option; apply the
                  # preference through the policy when Home Manager wraps them.
                  (lib.mkIf (cfg.allowUnsigned && !globalSettings && method == "policy") (
                    lib.setAttrByPath (
                      optionPath
                      ++ [
                        "policies"
                        "Preferences"
                        "xpinstall.signatures.required"
                      ]
                    ) false
                  ))

                  (lib.mkIf (method == "profile") (
                    lib.setAttrByPath (optionPath ++ [ "profiles" ]) (
                      lib.genAttrs cfg.profiles (
                        _:
                        {
                          extensions.packages = [ cfg.package ];
                        }
                        // lib.optionalAttrs (profileSettings != { }) { settings = profileSettings; }
                      )
                    )
                  ))

                  (lib.mkIf (cfg.managed != null) (
                    lib.mkMerge [
                      {
                        home.file."${target.managedStorageDir}/${extid}.json".text = managedManifest;
                      }
                      # The enforced variant when Home Manager wraps the browser;
                      # the 3rdparty policy wins over the per-user manifest.
                      # Ignored with programs.<browser>.package = null.
                      (lib.setAttrByPath
                        (
                          optionPath
                          ++ [
                            "policies"
                            "3rdparty"
                          ]
                        )
                        {
                          Extensions.${extid} = managedData;
                        }
                      )
                    ]
                  ))
                ]
                ++ lib.optionals globalSettings [
                  (lib.mkIf (method == "profile") (
                    lib.setAttrByPath (
                      optionPath
                      ++ [
                        "settings"
                        "extensions.autoDisableScopes"
                      ]
                    ) 14
                  ))

                  # Signature checks only have to be off while the XPI is unsigned.
                  (lib.mkIf cfg.allowUnsigned (
                    lib.setAttrByPath (
                      optionPath
                      ++ [
                        "settings"
                        "xpinstall.signatures.required"
                      ]
                    ) false
                  ))
                ]
              )
            );
        in
        {
          options.vaultconnect = {
            install = lib.mkEnableOption "the VaultConnect extension for the selected Firefox-family browsers";

            browsers = lib.mkOption {
              type = lib.types.listOf (lib.types.enum browserNames);
              default = [ ];
              example = [ "firefox" ];
              description = ''
                Firefox-family browsers to install into. Each name refers to its
                Home Manager module (`programs.<name>`; floorp is only available
                on Home Manager versions that provide it). When empty, every
                supported browser with `programs.<name>.enable = true` is used.
              '';
            };

            package = lib.mkOption {
              type = lib.types.package;
              default = defaultPackage;
              defaultText = lib.literalExpression "self.packages.\${pkgs.stdenv.hostPlatform.system}.vaultconnect-xpi";
              description = ''
                XPI package to install. Override with a signed build when
                allowUnsigned is false. Same layout as the default: the XPI at
                $out/vaultconnect.xpi (installMethod = policy) and under
                $out/share/mozilla/extensions/ (installMethod = profile).
              '';
            };

            allowUnsigned = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = ''
                Disable the browser's add-on signature requirement so the unsigned
                XPI from this flake loads. This applies to the whole browser, not
                only VaultConnect; prefer a signed XPI for shared or production use.
                Stock Firefox release builds ignore xpinstall.signatures.required,
                so they need a signed XPI or a build that allows unsigned add-ons.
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
                Managed settings written for the extension. Changes need a browser
                restart (Firefox reads managed storage at start-up). Requires
                vaultconnect.install = true.
              '';
            };

            installMethod = lib.mkOption {
              type = lib.types.enum [
                "auto"
                "policy"
                "profile"
              ];
              default = "auto";
              description = ''
                How the extension is installed.
                - policy: enterprise policy ExtensionSettings (force_installed, the XPI from
                  the Nix store). Needs Home Manager to wrap the selected browser
                  (`programs.<name>.package != null`). No sideloading preference is changed,
                  and the user cannot remove the extension.
                - profile: the XPI in each profile's extensions directory. Sideloaded add-ons
                  stay disabled until confirmed unless their scope is auto-enabled, so
                  extensions.autoDisableScopes is set to 14: only the profile scope (1) is
                  enabled without asking; user, application and system scopes still ask.
                - auto: policy when Home Manager wraps the selected browser, else profile.
                  Resolved separately for each selected browser.
              '';
            };

            profiles = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ "default" ];
              description = "Profiles of each selected browser that receive the VaultConnect extension (installMethod = profile).";
            };
          };

          config = lib.mkMerge [
            {
              assertions = [
                {
                  assertion = cfg.managed == null || cfg.install;
                  message = "vaultconnect.managed requires vaultconnect.install = true.";
                }
                {
                  assertion = !cfg.install || selectedBrowsers != [ ];
                  message = ''
                    vaultconnect.install requires at least one enabled supported Firefox-family
                    browser (programs.firefox, programs.librewolf or programs.floorp), or
                    vaultconnect.browsers set explicitly.
                  '';
                }
              ]
              ++ lib.concatMap (name: [
                {
                  assertion = !cfg.install || !(builtins.elem name selectedBrowsers) || browserExists name;
                  message = "vaultconnect.browsers includes \"${name}\", but Home Manager does not provide programs.${name}.";
                }
                {
                  assertion = !cfg.install || !(builtins.elem name selectedBrowsers) || browserEnabled name;
                  message = "vaultconnect.install requires programs.${name}.enable = true (or remove \"${name}\" from vaultconnect.browsers).";
                }
                {
                  assertion =
                    !cfg.install
                    || !(builtins.elem name selectedBrowsers)
                    || methodFor name != "policy"
                    || wrapped name;
                  message = "vaultconnect.installMethod = \"policy\" requires Home Manager to wrap ${name} (programs.${name}.package != null).";
                }
              ]) browserNames;
            }

            (lib.mkIf cfg.install (
              lib.mkMerge [
                {
                  warnings =
                    lib.optional (!cfg.allowUnsigned && cfg.package.drvPath == defaultPackage.drvPath)
                      "VaultConnect: allowUnsigned = false but the default XPI is unsigned; set allowUnsigned = true or provide a signed vaultconnect.package."
                    ++ lib.optionals cfg.allowUnsigned [
                      "VaultConnect: allowUnsigned = true disables add-on signature checks for the configured browser profiles; prefer a signed XPI."
                    ]
                    ++ lib.optionals (cfg.allowUnsigned && builtins.elem "firefox" selectedBrowsers) [
                      "VaultConnect: stock Firefox release builds ignore xpinstall.signatures.required; use a signed vaultconnect.package or a build that allows unsigned add-ons."
                    ];
                }

                (lib.mkMerge (map targetConfig browserNames))
              ]
            ))
          ];
        };
    };
}
