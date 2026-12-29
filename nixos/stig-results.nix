# One result for each rule DISA rates high in its NixOS STIG, read from each node's
# evaluated configuration. Evaluation only, nothing is built. The value is "passed",
# or what is wrong on which node. It reads the node itself, not containers on it.
#
# Takes a flake's `nixosConfigurations`.
nixosConfigurations:
let
  names = builtins.attrNames nixosConfigurations;
  inherit (nixosConfigurations.${builtins.head names}.pkgs) lib;

  # Each takes a node's `config` and says whether it meets DISA's check.
  checks = {
    V-268089 =
      c:
      (c.services.openssh.settings.Ciphers or null) == [
        "aes256-ctr"
        "aes192-ctr"
        "aes128-ctr"
      ];
    V-268130 =
      c:
      lib.elem (c.security.loginDefs.settings.ENCRYPT_METHOD or null) [
        "SHA512"
        "YESCRYPT"
      ];
    V-268131 =
      c:
      !lib.any (
        p:
        lib.elem (lib.getName p) [
          "busybox"
          "inetutils"
          "libtelnet"
        ]
      ) c.environment.systemPackages;
    V-268144 = c: c.boot.initrd.luks.devices != { };
    V-268146 = c: !c.networking.wireless.enable;
    V-268154 = c: c.nix.settings.require-sigs or true;
    V-268157 =
      c: lib.all (lib.hasPrefix "hmac-sha2-") (c.services.openssh.settings.Macs or [ "not set" ]);
    V-268159 = c: c.services.openssh.enable;
    V-268168 = c: lib.elem "fips=1" c.boot.kernelParams;
    V-268172 = c: c.services.getty.autologinUser == null && !c.services.displayManager.autoLogin.enable;
    V-268176 = c: c.services.openssh.settings.UsePAM or false;
  };

  result =
    check:
    let
      failing = builtins.filter (name: !check nixosConfigurations.${name}.config) names;
    in
    if failing == [ ] then "passed" else "failed on ${builtins.concatStringsSep ", " failing}";
in
if names == [ ] then
  throw "stig-results: no node to check"
else
  builtins.listToAttrs (
    map (id: {
      name = "stig: ${id}";
      value = result checks.${id};
    }) (builtins.attrNames checks)
  )
