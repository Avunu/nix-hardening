# What a caller of the module sees for V-268089, DISA's SSH cipher rule: whether the
# system builds, and what `hardening.results` says. Evaluation only.
{
  pkgs,
  lib,
  hardening,
}:
let

  system =
    module:
    lib.nixosSystem {
      modules = [
        hardening.nixosModule
        {
          nixpkgs.hostPlatform = "x86_64-linux";
          system.stateVersion = "26.05";
          services.openssh.enable = lib.mkDefault true;
        }
        module
      ];
    };
  node = module: (system module).config;
  refusals =
    config:
    map (a: a.message) (
      builtins.filter (a: !a.assertion && lib.hasPrefix "hardening:" a.message) config.assertions
    );
  result = config: config.hardening.results.V-268089 or "absent";

  disa = [
    "aes256-ctr"
    "aes192-ctr"
    "aes128-ctr"
  ];
  strong = [
    "chacha20-poly1305@openssh.com"
    "aes256-gcm@openssh.com"
    "aes128-gcm@openssh.com"
  ]
  ++ disa;

  profile = {
    rules.V-268089 = {
      level = "enforce";
      allowed = strong;
      deviation = {
        reason = "No FIPS mode";
        decided-by = "Gideon";
        review-by = "2027-12-29";
      };
    };
  };
  withProfile =
    module:
    node {
      imports = [
        (hardening.fromProfile profile)
        module
      ];
    };

  cbc.services.openssh.settings.Ciphers = [ "3des-cbc" ];
  level = value: { hardening.rules.V-268089.level = value; };

  failures = lib.runTests {
    testNothingIsCheckedUntilTurnedOn = {
      expr = [
        (refusals (node cbc))
        (result (node cbc))
      ];
      expected = [
        [ ]
        "absent"
      ];
    };

    testDisasOwnListRefusesAStockSystem = {
      expr = builtins.length (refusals (node (level "enforce")));
      expected = 1;
    };

    testDisasThreeCiphersPass = {
      expr =
        let
          c = node {
            imports = [ (level "enforce") ];
            services.openssh.settings.Ciphers = disa;
          };
        in
        [
          (refusals c)
          (result c)
        ];
      expected = [
        [ ]
        "passed"
      ];
    };

    testAProfilesDeviationBuildsAndIsNeverShownAsAPass = {
      expr =
        let
          c = withProfile { };
        in
        [
          (refusals c)
          (result c)
        ];
      expected = [
        [ ]
        "accepted deviation: No FIPS mode (Gideon, review by 2027-12-29)"
      ];
    };

    testACipherOutsideTheProfileRefusesTheBuild = {
      expr = refusals (withProfile cbc);
      expected = [ "hardening: V-268089: SSH offers ciphers that are not allowed: 3des-cbc" ];
    };

    testReportLevelSaysSoAndStillBuilds = {
      expr =
        let
          c = node {
            imports = [
              (level "report")
              cbc
            ];
          };
        in
        [
          (refusals c)
          (result c)
          (lib.any (lib.hasInfix "V-268089") c.warnings)
        ];
      expected = [
        [ ]
        "failed: SSH offers ciphers that are not allowed: 3des-cbc"
        true
      ];
    };

    testWideningDisasListNeedsADeviation = {
      expr = refusals (node {
        hardening.rules.V-268089 = {
          level = "enforce";
          allowed = strong;
        };
      });
      expected = [
        "hardening: V-268089: allows more than the guide does and records no deviation"
      ];
    };

    testADeviationWithNoDeciderIsRefused = {
      expr =
        (builtins.tryEval (
          result (node {
            imports = [
              (hardening.fromProfile {
                rules.V-268089 = {
                  level = "enforce";
                  allowed = strong;
                  deviation = {
                    reason = "No FIPS mode";
                    review-by = "2027-12-29";
                  };
                };
              })
            ];
          })
        )).success;
      expected = false;
    };

    testNoCipherListAtAllRefusesTheBuild = {
      expr = refusals (withProfile {
        services.openssh.settings.Ciphers = lib.mkForce null;
      });
      expected = [ "hardening: V-268089: sshd is left to choose its own ciphers" ];
    };

    testAMachineWithNoSshServerHasNothingToCheck = {
      expr = result (withProfile {
        services.openssh.enable = false;
      });
      expected = "not applicable: sshd is off";
    };

    testTheScorecardsProofSaysDeviationNotPass = {
      expr =
        (hardening.stigResults {
          node1 = system (hardening.fromProfile profile);
        })."stig: V-268089";
      expected = "accepted deviation on node1: No FIPS mode (Gideon, review by 2027-12-29)";
    };

    testTheScorecardsProofWithoutTheModuleIsDisasList = {
      expr =
        (hardening.stigResults {
          node1 = lib.nixosSystem {
            modules = [
              {
                nixpkgs.hostPlatform = "x86_64-linux";
                system.stateVersion = "26.05";
                services.openssh.enable = true;
              }
            ];
          };
        })."stig: V-268089";
      expected = "failed on node1";
    };
  };
in
pkgs.runCommand "ssh-ciphers-tests" { } (
  if failures == [ ] then
    "touch $out"
  else
    throw "ssh-ciphers: ${lib.generators.toPretty { } failures}"
)
