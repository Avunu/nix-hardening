"""The security scorecard: print where a set of rule files stands, and say which
rules that claim to be met have no passing proof in this run.

A rule file is YAML with a `source.guide` name and a `rules` list. Each rule has
an `id`, a `severity` and a `status`, and a `met` rule names its proof:

    tests:  custom/addon/tests/test_x.py::TestX.test_y  (an Odoo test, read from
            --odoo-log), or any other name, looked up in --results
    lint:   linter rules, proven by --lint-passed

Report only: the exit status is 0 whatever the rules say. It is 2 when an input
cannot be read, so that a broken report is never mistaken for a clean one.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path

import yaml

STATUSES = (
    "met",
    "untested",
    "partial",
    "gap",
    "not_verified",
    "needs_decision",
    "not_applicable",
    "not_checked",
)
NOT_PROVEN = "not_proven"
# Never written in a rule file: a proof says it, when the system meets an organization's
# own list and not the guide's. It is not a pass.
ACCEPTED = "accepted"
_ACCEPTED_PROOF = "accepted deviation"
_REVIEW_BY = re.compile(r"review by (\d{4}-\d{2}-\d{2})")

# The groups of the all-guides view. Only a proven rule counts as passing: what
# nobody or nothing has checked is shown apart, never as a pass.
GROUPS = {
    "Passing": ("met",),
    "Accepted": (ACCEPTED,),
    "Failing": ("gap", "partial", "needs_decision"),
    "Unproven": (NOT_PROVEN, "untested", "not_verified"),
    "Not checked": ("not_checked",),
    "Does not apply": ("not_applicable",),
}

# Odoo logs each test under its module's logger (odoo/tests/result.py): "Starting
# Class.method ..." first, then "skipped ...", "FAIL: ..." or "ERROR: ..." when it
# did not pass. A failed subtest is logged as "Subtest Class.method (...)".
_EVENT = re.compile(
    r" (?P<module>odoo(?:\.addons)?\.[\w.]+): "
    r"(?P<kind>Starting|skipped|FAIL:|ERROR:) (?:Subtest )?"
    r"(?P<test>\w+\.test\w*)"
)
# Logged once, after the last test. Without it the run stopped part way, and a
# test that only ever "Started" may be the one that stopped it.
_FINISHED = re.compile(r" odoo\.service\.server: \d+ post-tests in ")


class InputError(Exception):
    """An input the report cannot be trusted without."""


def read_odoo_log(text: str) -> dict[str, str]:
    """`{"odoo.addons.a.tests.test_x:TestX.test_y": outcome}` for each test run."""
    outcomes: dict[str, str] = {}
    finished = False
    for line in text.splitlines():
        if _FINISHED.search(line):
            finished = True
        match = _EVENT.search(line)
        if not match:
            continue
        key = f"{match['module']}:{match['test']}"
        kind = match["kind"]
        if kind == "Starting":
            outcomes.setdefault(key, "passed")
        elif kind == "skipped":
            if outcomes.get(key) != "failed":
                outcomes[key] = "skipped"
        else:
            outcomes[key] = "failed"
    if not finished:
        return {
            key: "did not finish" if outcome == "passed" else outcome
            for key, outcome in outcomes.items()
        }
    return outcomes


def merge(results: dict[str, str], more: dict[str, str]) -> None:
    """Add one input's outcomes. A proof that did not pass anywhere stays so, and a
    failure wins over an accepted deviation."""
    for key, outcome in more.items():
        had = results.get(key, "passed")
        if had == "passed" or (had.startswith(_ACCEPTED_PROOF) and outcome != "passed"):
            results[key] = outcome


def odoo_key(test: str) -> str | None:
    """The log's name for `path/addon/tests/test_x.py::TestX.test_y`, else None."""
    path, sep, name = test.partition("::")
    if not sep or not path.endswith(".py"):
        return None
    parts = Path(path).with_suffix("").parts
    if "tests" not in parts:
        return None
    start = parts.index("tests") - 1
    if start < 0:
        return None
    return f"odoo.addons.{'.'.join(parts[start:])}:{name}"


def missing_proof(rule: dict, results: dict[str, str], lint_passed: bool) -> list[str]:
    """Why a `met` rule is not proven by this run; empty when it is."""
    tests = rule.get("tests") or []
    lint = rule.get("lint") or []
    if not tests and not lint:
        return ["names no test or lint rule"]
    reasons = []
    for test in tests:
        outcome = results.get(odoo_key(test) or test, "not run")
        if outcome != "passed":
            reasons.append(f"{test}: {outcome}")
    if not lint_passed:
        reasons.extend(f"lint {name}: not run" for name in lint)
    return reasons


def _in_date(outcome: str) -> bool:
    """Whether an accepted deviation's review date has not passed."""
    found = _REVIEW_BY.search(outcome)
    return bool(found) and found[1] >= date.today().isoformat()


def accepted_proofs(
    rule: dict, results: dict[str, str], lint_passed: bool
) -> list[str]:
    """The rule's accepted deviations, when every other proof it names passed. A rule
    that records a shortfall of its own (`partial`, say) keeps it."""
    if rule["status"] not in ("met", "gap"):
        return []
    accepted = []
    for test in rule.get("tests") or []:
        outcome = results.get(odoo_key(test) or test, "not run")
        if outcome.startswith(_ACCEPTED_PROOF) and _in_date(outcome):
            accepted.append(f"{test}: {outcome}")
        elif outcome != "passed":
            return []
    if rule.get("lint") and not lint_passed:
        return []
    return accepted


def load_rules(path: Path) -> tuple[str, list[dict]]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        guide = str(data["source"]["guide"])
        rules = list(data["rules"])
        seen: set[str] = set()
        for rule in rules:
            if rule["id"] in seen:
                raise InputError(f"{path}: {rule['id']} is there twice")
            seen.add(rule["id"])
            if not isinstance(rule["severity"], str):
                raise InputError(f"{path}: {rule['id']}: severity is not a word")
            for field in ("tests", "lint", "csf"):
                value = rule.get(field) or []
                if not isinstance(value, list) or not all(
                    isinstance(item, str) for item in value
                ):
                    raise InputError(
                        f"{path}: {rule['id']}: {field} is not a list of names"
                    )
            if rule["status"] not in STATUSES:
                raise InputError(
                    f"{path}: {rule['id']} has unknown status {rule['status']!r}"
                )
    except (OSError, yaml.YAMLError, KeyError, TypeError, AttributeError) as error:
        raise InputError(f"{path}: {error!r}") from error
    if not rules:
        raise InputError(f"{path}: no rules")
    return guide, rules


def _cell(text: object) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def _table(head: list[str], rows: list[list[object]]) -> list[str]:
    lines = [head, ["---"] * len(head), *rows]
    return [f"| {' | '.join(_cell(c) for c in row)} |" for row in lines]


def shown_status(
    rules: list[dict], results: dict[str, str], lint_passed: bool
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Each rule's status in this run, and why any `met` rule is not proven."""
    shown: dict[str, str] = {}
    reasons: dict[str, list[str]] = {}
    for rule in rules:
        status = rule["status"]
        if status not in ("not_applicable", "not_checked") and accepted_proofs(
            rule, results, lint_passed
        ):
            status = ACCEPTED
        elif status == "met":
            why = missing_proof(rule, results, lint_passed)
            if why:
                status, reasons[rule["id"]] = NOT_PROVEN, why
        shown[rule["id"]] = status
    return shown, reasons


def _severities(rules: list[dict]) -> list[str]:
    found = {r["severity"] for r in rules}
    known = ["high", "medium", "low"]
    return [s for s in known if s in found] + sorted(found - set(known))


def summary(
    loaded: list[tuple[str, list[dict]]], results: dict[str, str], lint_passed: bool
) -> str:
    """Every guide by severity, in one table."""
    counts: Counter = Counter()
    for guide, rules in loaded:
        shown, _ = shown_status(rules, results, lint_passed)
        for rule in rules:
            group = next(g for g, of in GROUPS.items() if shown[rule["id"]] in of)
            counts[guide, rule["severity"], group] += 1
    every = [rule for _, rules in loaded for rule in rules]
    rows = []
    for guide, severity in (
        *((g, s) for g, rules in loaded for s in _severities(rules)),
        *(("All guides", s) for s in _severities(every)),
    ):
        per = [
            sum(
                n
                for (g, s, group), n in counts.items()
                if s == severity and group == name and guide in (g, "All guides")
            )
            for name in GROUPS
        ]
        rows.append([guide, severity, *per, sum(per)])
    out = ["## Where every guide stands", ""]
    out += _table(["Guide", "Severity", *GROUPS, "All"], rows)
    return "\n".join(out) + "\n"


def report(
    guide: str, rules: list[dict], results: dict[str, str], lint_passed: bool
) -> str:
    shown, reasons = shown_status(rules, results, lint_passed)

    out = [f"## {_cell(guide)}", ""]
    counts = Counter((shown[r["id"]], r["severity"]) for r in rules)
    severities = _severities(rules)
    rows = []
    for status in (NOT_PROVEN, ACCEPTED, *STATUSES):
        per = [counts[status, s] for s in severities]
        if sum(per):
            rows.append([status, *per, sum(per)])
    out += _table(["Status", *severities, "All"], rows)

    outcomes: Counter = Counter()
    for rule in rules:
        if rule["status"] not in ("not_applicable", "not_checked"):
            for outcome in rule.get("csf") or ["none named"]:
                outcomes[outcome, shown[rule["id"]]] += 1
    if any(rule.get("csf") for rule in rules):
        names = sorted({outcome for outcome, _ in outcomes})
        used = [
            s
            for s in (NOT_PROVEN, ACCEPTED, *STATUSES)
            if any(k == s for _, k in outcomes)
        ]
        out += ["", "### By NIST CSF outcome", ""]
        out += ["A rule can count under more than one outcome.", ""]
        out += _table(
            ["Outcome", *used],
            [[name, *(outcomes[name, s] for s in used)] for name in names],
        )

    high = [
        r
        for r in rules
        if r["severity"] == "high"
        and r["status"] not in ("not_applicable", "not_checked")
    ]
    if high:
        out += ["", "### Rated high", ""]
        out += _table(
            ["Rule", "Status", "What it asks"],
            [
                [r["id"], shown[r["id"]], r.get("our_rule") or r.get("title", "")]
                for r in high
            ],
        )
    if reasons:
        out += ["", "### Marked met, but not proven in this run", ""]
        out += _table(
            ["Rule", "Why"], [[rule, "; ".join(why)] for rule, why in reasons.items()]
        )
    accepted = [
        [rule["id"], "; ".join(accepted_proofs(rule, results, lint_passed))]
        for rule in rules
        if shown[rule["id"]] == ACCEPTED
    ]
    if accepted:
        out += ["", "### Accepted deviations", ""]
        out += _table(["Rule", "Why"], accepted)
    broken = []
    for rule in rules:
        if rule["status"] != "met" and shown[rule["id"]] != ACCEPTED:
            why = missing_proof({"tests": rule.get("tests")}, results, False)
            if rule.get("tests") and why:
                broken.append([rule["id"], "; ".join(why)])
    if broken:
        out += ["", "### Tests cited by other rules that did not pass", ""]
        out += _table(["Rule", "Why"], broken)
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="security-scorecard", description=__doc__.split("\n\n")[0]
    )
    parser.add_argument("rules", nargs="+", type=Path, help="rule files (YAML)")
    parser.add_argument(
        "--odoo-log",
        action="append",
        default=[],
        type=Path,
        help="the log of an Odoo test run",
    )
    parser.add_argument(
        "--results",
        action="append",
        default=[],
        type=Path,
        help='a JSON object of {"proof name": "passed" or why not}',
    )
    parser.add_argument(
        "--lint-passed", action="store_true", help="the lint gate passed on this commit"
    )
    args = parser.parse_args(argv)

    try:
        results: dict[str, str] = {}
        for path in args.odoo_log:
            merge(results, read_odoo_log(path.read_text("utf-8", errors="replace")))
        for path in args.results:
            more = json.loads(path.read_text("utf-8"))
            if not isinstance(more, dict):
                raise InputError(f"{path}: not a JSON object of results")
            merge(results, more)
        loaded = [load_rules(path) for path in args.rules]
    except (InputError, OSError, ValueError, TypeError) as error:
        print(f"security-scorecard: {error}", file=sys.stderr)
        return 2

    print("# Security scorecard\n")
    print("Report only: nothing here fails a build. It covers only the guides below.")
    print("Not measured: training, incident response, vendor reviews.\n")
    print(summary(loaded, results, args.lint_passed))
    for guide, rules in loaded:
        print(report(guide, rules, results, args.lint_passed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
