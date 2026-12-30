# One result for each rule of DISA's PostgreSQL and NGINX STIGs that an app's container
# settings can answer. Evaluation only, nothing is built, so it says what is configured,
# not what is running. The value is "passed", or what is wrong on which node.
#
# Takes a flake's `nixosConfigurations` and the names of the containers to read.
{ nixosConfigurations, containers }:
let
  nodes = builtins.attrNames nixosConfigurations;
  inherit (nixosConfigurations.${builtins.head nodes}.pkgs) lib;

  loopback =
    line:
    lib.hasPrefix "local " line || lib.hasInfix "127.0.0.1/32" line || lib.hasInfix "::1/128" line;
  rows =
    text:
    builtins.filter (line: lib.hasPrefix "local " line || lib.hasPrefix "host" line) (
      lib.splitString "\n" text
    );

  # Each takes the node's `config` and the container's, and says whether DISA's check is met.
  checks = {
    # PostgreSQL stores only salted hashes of passwords.
    V-261891 =
      _: c: (c.services.postgresql.settings.password_encryption or "scram-sha-256") == "scram-sha-256";
    # Passwords do not cross a network: PostgreSQL only takes connections from its own host.
    V-261892 =
      _: c:
      (c.services.postgresql.settings.listen_addresses or "localhost") == "localhost"
      && lib.all loopback (rows c.services.postgresql.authentication);
    # A PostgreSQL major its maker still supports (15 and later: 14 ended in November 2026).
    V-283674 = _: c: lib.versionAtLeast c.services.postgresql.package.version "15";
    # NGINX offers TLS 1.2 at the least.
    V-278381 =
      _: c:
      lib.all (
        p:
        lib.elem p [
          "TLSv1.2"
          "TLSv1.3"
        ]
      ) (lib.splitString " " c.services.nginx.sslProtocols);
    # NGINX's log goes to the journal, and the node ships the journal on.
    V-278396 =
      node: c:
      lib.hasInfix "access_log syslog:" c.services.nginx.commonHttpConfig && node.services.vector.enable;
  };

  result =
    check:
    let
      failing = lib.concatMap (
        node:
        let
          c = nixosConfigurations.${node}.config;
        in
        map (name: "${name} on ${node}") (
          builtins.filter (name: !check c c.containers.${name}.config) containers
        )
      ) nodes;
    in
    if failing == [ ] then "passed" else "failed for ${builtins.concatStringsSep ", " failing}";
in
if nodes == [ ] || containers == [ ] then
  throw "container-results: no node or no container to check"
else
  builtins.listToAttrs (
    map (id: {
      name = "stig: ${id}";
      value = result checks.${id};
    }) (builtins.attrNames checks)
  )
