# nix-hardening

Security checks that Avunu's projects share: the rules, the checks that answer them, and
the scorecard. Each project keeps its own rule files and facts. An organization keeps its
choices as data, such as
[hardening-standards-profile](https://github.com/Avunu/hardening-standards-profile).

```
project's rule files (YAML)  ─┐
project's test log, lint     ─┼─> scorecard ─> summary page of the run
NixOS checks (for clusters)  ─┘
```

The scorecard only reports. A rule of the NixOS module can stop a build, and only when
something sets it to `enforce`.

**Never name a client here**, in code, tests, commit messages or pull requests.

## What is here

| Path                     | What it is                                                  |
| ------------------------ | ----------------------------------------------------------- |
| `modules/default.nix`    | NixOS module: rules a system checks on itself, off by default |
| `modules/from-profile.nix` | Turns an organization's profile (TOML) into module settings |
| `action.yml`             | The GitHub action a project's workflow calls                |
| `python/scorecard.py`    | Reads rule files and proofs, prints the report              |
| `nixos/stig-results.nix` | Checks each node against the high rules of DISA's NixOS STIG |
| `nixos/container-results.nix` | Checks app containers against DISA's PostgreSQL and NGINX STIGs |

A STIG is a hardening guide published by DISA, a US Department of Defense agency.

## Rules in the module

| Rule | What it checks |
| --- | --- |
| `V-268089` | SSH offers only allowed ciphers. DISA's three, unless a recorded deviation allows more |

```nix
imports = [
  nix-hardening.nixosModules.default
  (nix-hardening.lib.fromProfile "${hardening-profile}/profile.toml")
];
```

Each rule has a `level`: `off` (the default), `report` (warn, still build) or `enforce`
(refuse to build). `config.hardening.results` says where each rule stands. A system that
meets its own list and not the guide's is an `accepted deviation`, never `passed`.

## Use the scorecard

```yaml
- uses: Avunu/nix-hardening@<commit>
  with:
    rules: docs/security/*.yaml
    lint-passed: "true"
```

## Check it

`nix flake check` runs the tests.
