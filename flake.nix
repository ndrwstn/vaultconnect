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
                    and (.minimum_chrome_version == null)
                    and (.background.service_worker == null)
                    and ([.permissions[] | select(. == "offscreen")] | length == 0)
                  ' manifest.json

                  unzip -Z1 "$xpi" | grep -qx 'src/bg/main.js'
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

      # Installs the extension into home-manager managed LibreWolf profiles.
      # It configures the browser, not VaultConnect itself (the extension has no
      # storage.managed support; server and settings are entered in its UI).
      homeModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.vaultconnect;
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.vaultconnect-xpi;
        in
        {
          options.vaultconnect = {
            install = lib.mkEnableOption "the VaultConnect extension for LibreWolf";

            allowUnsigned = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = ''
                Disable the browser's add-on signature requirement so the unsigned
                XPI from this flake loads. Set to false when installing a signed build.
              '';
            };

            profiles = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ "default" ];
              description = "LibreWolf profiles that receive the VaultConnect extension.";
            };
          };

          config = lib.mkIf cfg.install {
            assertions = [
              {
                assertion = config.programs.librewolf.enable;
                message = "vaultconnect.install requires programs.librewolf.enable = true (it manages LibreWolf profiles).";
              }
            ];

            # Profile-scope extensions need sideloading enabled; signature checks
            # only have to be off while the XPI is unsigned.
            programs.librewolf.settings = lib.mkMerge [
              { "extensions.autoDisableScopes" = 0; }
              (lib.mkIf cfg.allowUnsigned { "xpinstall.signatures.required" = false; })
            ];

            programs.librewolf.profiles = lib.genAttrs cfg.profiles (_: {
              extensions.packages = [ package ];
            });
          };
        };
    };
}
