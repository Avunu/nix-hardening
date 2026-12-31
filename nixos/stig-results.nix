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

  # A node that carries this repository's module and has the rule turned on answers for
  # itself, so its own deviation counts. Otherwise DISA's check decides.
  moduleSays = id: name: nixosConfigurations.${name}.config.hardening.results.${id} or null;

  result =
    id: check:
    let
      join = builtins.concatStringsSep ", ";
      said = lib.genAttrs names (moduleSays id);
      saying =
        prefix: builtins.filter (name: said.${name} != null && lib.hasPrefix prefix said.${name}) names;
      failing =
        saying "failed"
        ++ builtins.filter (name: said.${name} == null && !check nixosConfigurations.${name}.config) names;
      accepted = saying "accepted deviation: ";
      reason = name: lib.removePrefix "accepted deviation: " said.${name};
      reasons = lib.unique (map reason accepted);
      # One reason for all is said once; different ones are said node by node.
      deviations =
        if builtins.length reasons == 1 then
          "on ${join accepted}: ${builtins.head reasons}"
        else
          builtins.concatStringsSep "; " (map (name: "on ${name}: ${reason name}") accepted);
    in
    if failing != [ ] then
      "failed on ${join (builtins.filter (name: builtins.elem name failing) names)}"
    else if accepted != [ ] then
      "accepted deviation ${deviations}"
    else if saying "not applicable" == names then
      said.${builtins.head names}
    else
      "passed";
in
if names == [ ] then
  throw "stig-results: no node to check"
else
  builtins.listToAttrs (
    map (id: {
      name = "stig: ${id}";
      value = result id checks.${id};
    }) (builtins.attrNames checks)
  )
