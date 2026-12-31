# What a caller of the module sees for V-268089, DISA's SSH cipher rule: whether the
# system builds, and what `hardening.results` says. Evaluation only.
{
  pkgs,
  lib,
  hardening,
}:
let
  bare = {
    nixpkgs.hostPlatform = "x86_64-linux";
    system.stateVersion = "26.05";
  };
  system =
    module:
    lib.nixosSystem {
      modules = [
        hardening.nixosModule
        bare
        { services.openssh.enable = lib.mkDefault true; }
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
  # Whether the assertions can be read at all, which a build must do.
  builds = config: (builtins.tryEval (builtins.deepSeq (refusals config) true)).success;

  disa = [
    "aes256-ctr"
    "aes192-ctr"
    "aes128-ctr"
  ];
  gcm = [
    "chacha20-poly1305@openssh.com"
    "aes256-gcm@openssh.com"
    "aes128-gcm@openssh.com"
  ];

  deviation = {
    ciphers = gcm;
    reason = "No FIPS mode";
    decided-by = "Gideon";
    review-by = "2999-12-31";
  };
  profileWith = given: {
    rules.V-268089 = {
      level = "enforce";
      deviation = given;
    };
  };
  profile = profileWith deviation;
  withProfile =
    module:
    node {
      imports = [
        (hardening.fromProfile profile)
        module
      ];
    };
  fromData = data: node (hardening.fromProfile data);

  cbc.services.openssh.settings.Ciphers = [ "3des-cbc" ];
  level = value: { hardening.rules.V-268089.level = value; };
  accepted = "accepted deviation: No FIPS mode (Gideon, review by 2999-12-31)";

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
        accepted
      ];
    };

    testACipherOutsideTheDeviationRefusesTheBuild = {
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

    testASiteCannotWidenTheListUnderTheProfilesReason = {
      expr = builds (withProfile {
        hardening.rules.V-268089.deviation.ciphers = gcm ++ [ "3des-cbc" ];
      });
      expected = false;
    };

    testADeviationWithNoDeciderDoesNotBuild = {
      expr = builds (fromData (profileWith (removeAttrs deviation [ "decided-by" ])));
      expected = false;
    };

    testADeviationWithNoReviewDateDoesNotBuild = {
      expr = builds (fromData (profileWith (removeAttrs deviation [ "review-by" ])));
      expected = false;
    };

    testAReviewDateThatIsNotADateDoesNotBuild = {
      expr = builds (fromData (profileWith (deviation // { review-by = "never"; })));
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
          node2 = system (hardening.fromProfile profile);
        })."stig: V-268089";
      expected = "accepted deviation on node1, node2: No FIPS mode (Gideon, review by 2999-12-31)";
    };

    testTheScorecardsProofNamesEachNodesOwnDeviation = {
      expr =
        (hardening.stigResults {
          node1 = system (hardening.fromProfile profile);
          node2 = system (hardening.fromProfile (profileWith (deviation // { reason = "Old clients"; })));
        })."stig: V-268089";
      expected = "accepted deviation on node1: No FIPS mode (Gideon, review by 2999-12-31); on node2: Old clients (Gideon, review by 2999-12-31)";
    };

    testTheScorecardsProofIsNotAPassWhereNoNodeRunsSsh = {
      expr =
        (hardening.stigResults {
          node1 = system {
            imports = [ (hardening.fromProfile profile) ];
            services.openssh.enable = false;
          };
        })."stig: V-268089";
      expected = "not applicable: sshd is off";
    };

    testTheScorecardsProofWithoutTheModuleIsDisasList = {
      expr =
        (hardening.stigResults {
          node1 = lib.nixosSystem {
            modules = [
              bare
              { services.openssh.enable = true; }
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
