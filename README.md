# nix-hardening

Security checks that Avunu's projects share. Each project keeps its own rule files;
this repository holds only what is the same for all of them.

```
project's rule files (YAML)  ─┐
project's test log, lint     ─┼─> scorecard ─> summary page of the run
NixOS checks (for clusters)  ─┘
```

The scorecard only reports: no rule's status fails a build.

**Never name a client here**, in code, tests, commit messages or pull requests.

## What is here

| Path                     | What it is                                                  |
| ------------------------ | ----------------------------------------------------------- |
| `action.yml`             | The GitHub action a project's workflow calls                |
| `python/scorecard.py`    | Reads rule files and proofs, prints the report              |
| `nixos/stig-results.nix` | Checks each node against the high rules of DISA's NixOS STIG |
| `nixos/container-results.nix` | Checks app containers against DISA's PostgreSQL and NGINX STIGs |

A STIG is a hardening guide published by DISA, a US Department of Defense agency.

## Use it

```yaml
- uses: Avunu/nix-hardening@<commit>
  with:
    rules: docs/security/*.yaml
    lint-passed: "true"
```

This repository is private. Its Actions settings let the organization's other private
repositories use the action.

## Check it

`nix flake check` runs the unit tests.
