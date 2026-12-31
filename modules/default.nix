# Rules from DISA's guides that a system checks on itself as it is evaluated. Every rule
# is off until something turns it on: a site, or a profile through `fromProfile`.
# `report` says where the system stands and still builds. `enforce` refuses to build one
# that fails.
{ config, lib, ... }:
let
  inherit (lib) mkOption types;

  ssh = config.services.openssh;

  # ANIX-00-000150, high: "NixOS must implement DoW-approved encryption to protect the
  # confidentiality of remote access sessions." DISA's answer is these three, for FIPS.
  guide = [
    "aes256-ctr"
    "aes192-ctr"
    "aes128-ctr"
  ];

  rule = config.hardening.rules.V-268089;
  offered = ssh.settings.Ciphers or null;
  refused = lib.subtractLists rule.allowed offered;

  # null when the system meets what the rule, as set here, asks.
  problem =
    if rule.deviation == null && lib.subtractLists guide rule.allowed != [ ] then
      "allows more than the guide does and records no deviation"
    else if offered == null || offered == [ ] then
      "sshd is left to choose its own ciphers"
    else if refused != [ ] then
      "SSH offers ciphers that are not allowed: ${lib.concatStringsSep ", " refused}"
    else
      null;

  # An accepted deviation is never "passed": it is not what the guide asks.
  result =
    if !ssh.enable then
      "not applicable: sshd is off"
    else if problem != null then
      "failed: ${problem}"
    else if lib.subtractLists guide offered != [ ] then
      "accepted deviation: ${rule.deviation.reason} (${rule.deviation.decidedBy}, review by ${rule.deviation.reviewBy})"
    else
      "passed";

  failing = ssh.enable && problem != null;

  deviation = types.submodule {
    options = lib.genAttrs [ "reason" "decidedBy" "reviewBy" ] (
      _: mkOption { type = types.nonEmptyStr; }
    );
  };
in
{
  options.hardening = {
    rules.V-268089 = {
      level = mkOption {
        type = types.enum [
          "off"
          "report"
          "enforce"
        ];
        default = "off";
        description = "Whether the SSH cipher rule is checked, and whether failing it stops the build.";
      };
      allowed = mkOption {
        type = types.listOf types.str;
        default = guide;
        description = "The ciphers sshd may offer. More than the guide's needs a `deviation`.";
      };
      deviation = mkOption {
        type = types.nullOr deviation;
        default = null;
        description = "Why this system allows more than the guide, who decided it, and until when.";
      };
    };
    results = mkOption {
      type = types.attrsOf types.str;
      readOnly = true;
      description = "Where each rule that is turned on stands on this system.";
    };
  };

  config = {
    hardening.results = lib.optionalAttrs (rule.level != "off") { V-268089 = result; };

    assertions = [
      {
        assertion = !(rule.level == "enforce" && failing);
        message = "hardening: V-268089: ${toString problem}";
      }
    ];

    warnings = lib.optional (
      rule.level == "report" && failing
    ) "hardening: V-268089 (report only): ${toString problem}";
  };
}
