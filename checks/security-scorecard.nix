# The report's unit tests, and one run of the packaged command.
{ pkgs, scorecard }:
let
  python = pkgs.python3.withPackages (ps: [ ps.pyyaml ]);
in
pkgs.runCommand "security-scorecard-tests"
  {
    nativeBuildInputs = [
      python
      scorecard
    ];
  }
  ''
    PYTHONPATH=${../python} python -m unittest discover -v -s ${../tests}

    printf '%s\n' \
      'source: {guide: Example}' \
      'rules: [{id: X-1, severity: high, status: gap, title: An example}]' > rules.yaml
    security-scorecard rules.yaml > report.md
    grep -F '| X-1 | gap | An example |' report.md
    touch $out
  ''
