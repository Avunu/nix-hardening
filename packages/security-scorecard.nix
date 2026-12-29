# python/scorecard.py: the security scorecard over a repository's rule files and
# test results. It only reports (docs/library.md, Packages).
{
  lib,
  writeShellApplication,
  python3,
}:

let
  python = python3.withPackages (ps: [ ps.pyyaml ]);
in
writeShellApplication {
  name = "security-scorecard";
  text = ''
    exec ${lib.getExe python} ${../python/scorecard.py} "$@"
  '';
}
