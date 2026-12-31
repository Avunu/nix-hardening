import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import scorecard

TEST = "custom/example_api/tests/test_x.py::TestX.test_y"
PREFIX = "2026-12-29 10:00:00,000 7 INFO db "
MODULE = "odoo.addons.example_api.tests.test_x: "
END = PREFIX + "odoo.service.server: 1 post-tests in 0.10s, 3 queries"


def log(*events: str, end: bool = True) -> str:
    lines = [PREFIX + MODULE + event for event in events]
    return "\n".join([*lines, END] if end else lines)


def rule(**extra) -> dict:
    return {"id": "X-1", "severity": "high", "status": "met", **extra}


def outcome(text: str) -> list[str]:
    results = scorecard.read_odoo_log(text)
    return scorecard.missing_proof(rule(tests=[TEST]), results, False)


class TestProof(unittest.TestCase):
    def test_a_test_that_ran_and_passed_proves_the_rule(self):
        self.assertEqual(outcome(log("Starting TestX.test_y ...")), [])

    def test_a_test_that_is_gone_proves_nothing(self):
        self.assertEqual(outcome(log()), [f"{TEST}: not run"])

    def test_a_skipped_test_proves_nothing(self):
        text = log("Starting TestX.test_y ...", "skipped TestX.test_y : no browser")
        self.assertEqual(outcome(text), [f"{TEST}: skipped"])

    def test_a_failure_an_error_and_a_failed_subtest_prove_nothing(self):
        for event in (
            "FAIL: TestX.test_y",
            "ERROR: TestX.test_y",
            "FAIL: Subtest TestX.test_y (route='/v1/x')",
        ):
            with self.subTest(event):
                text = log("Starting TestX.test_y ...", event)
                self.assertEqual(outcome(text), [f"{TEST}: failed"])

    def test_a_run_that_stopped_part_way_proves_nothing(self):
        text = log("Starting TestX.test_y ...", end=False)
        self.assertEqual(outcome(text), [f"{TEST}: did not finish"])

    def test_the_same_name_in_another_module_is_another_test(self):
        text = (
            PREFIX + "odoo.addons.example_core.tests.test_x: Starting TestX.test_y ..."
        )
        self.assertEqual(outcome(text + "\n" + END), [f"{TEST}: not run"])

    def test_a_later_skip_does_not_hide_a_failure(self):
        text = log("FAIL: TestX.test_y", "skipped TestX.test_y : no browser")
        self.assertEqual(outcome(text), [f"{TEST}: failed"])

    def test_a_failure_in_one_input_is_not_overwritten_by_a_pass(self):
        results = {"a": "failed"}
        scorecard.merge(results, {"a": "passed", "b": "passed"})
        self.assertEqual(results, {"a": "failed", "b": "passed"})

    def test_a_named_proof_comes_from_the_results(self):
        named = rule(tests=["check: security-policy"])
        passed = {"check: security-policy": "passed"}
        self.assertEqual(scorecard.missing_proof(named, passed, False), [])
        self.assertTrue(scorecard.missing_proof(named, {}, False))

    def test_a_lint_rule_needs_the_lint_gate(self):
        linted = rule(lint=["sql-injection"])
        self.assertEqual(scorecard.missing_proof(linted, {}, True), [])
        self.assertTrue(scorecard.missing_proof(linted, {}, False))

    def test_a_met_rule_with_no_proof_named_is_not_proven(self):
        self.assertTrue(scorecard.missing_proof(rule(), {}, True))


class TestCommand(unittest.TestCase):
    def test_input_of_the_wrong_shape_is_refused(self):
        good = "source: {guide: G}\nrules: [{id: X-1, severity: high, status: gap}]"
        bad_rules = (
            "source: {guide: G}\nrules: [{id: X-1, severity: 1, status: gap}]",
            "source: {guide: G}\n"
            "rules: [{id: X-1, severity: high, status: met, tests: 3}]",
        )
        with tempfile.TemporaryDirectory() as folder:
            rules = Path(folder, "rules.yaml")
            results = Path(folder, "results.json")
            results.write_text("[]")
            rules.write_text(good)
            runs = [[str(rules), "--results", str(results)]]
            for index, text in enumerate(bad_rules):
                path = Path(folder, f"bad{index}.yaml")
                path.write_text(text)
                runs.append([str(path)])
            for argv in runs:
                with self.subTest(argv), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(scorecard.main(argv), 2)

    def run_main(self, text: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.yaml"
            path.write_text(text, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = scorecard.main([str(path)])
        return code, out.getvalue()

    def test_an_unproven_rule_is_reported_and_blocks_nothing(self):
        code, out = self.run_main(
            "source: {guide: G}\n"
            "rules: [{id: X-1, severity: high, status: met, our_rule: a|b,"
            f" tests: ['{TEST}']}}]\n"
        )
        self.assertEqual(code, 0)
        self.assertIn("| X-1 | not_proven | a\\|b |", out)
        self.assertIn(f"| X-1 | {TEST}: not run |", out)

    def test_outcomes_are_counted_and_other_rules_tests_are_checked(self):
        _, out = self.run_main(
            "source: {guide: G}\n"
            "rules: [{id: X-1, severity: low, status: partial, csf: [PR.AA-05],"
            f" tests: ['{TEST}']}}]\n"
        )
        self.assertIn("| PR.AA-05 | 1 |", out)
        self.assertIn("did not pass", out)

    def test_a_file_it_cannot_trust_is_an_error_not_a_clean_report(self):
        for text in (
            "rules: [",
            "source: {guide: G}\nrules: []\n",
            "source: {guide: G}\nrules: [{id: X, severity: low, status: fine}]\n",
            (
                "source: {guide: G}\nrules: [{id: X, severity: low, status: gap},"
                " {id: X, severity: low, status: gap}]\n"
            ),
        ):
            with self.subTest(text):
                self.assertEqual(self.run_main(text)[0], 2)


class TestSummary(unittest.TestCase):
    def test_only_a_proven_rule_counts_as_passing(self):
        rules = [
            rule(id="X-1", lint=["a"]),
            rule(id="X-2", tests=[TEST]),
            rule(id="X-3", status="untested"),
            rule(id="X-4", status="not_checked"),
        ]
        table = scorecard.summary([("Guide", rules)], {}, lint_passed=True)
        self.assertIn("| Guide | high | 1 | 0 | 0 | 2 | 1 | 0 | 4 |", table)
        self.assertIn("| All guides | high | 1 | 0 | 0 | 2 | 1 | 0 | 4 |", table)


class TestAcceptedDeviation(unittest.TestCase):
    SAID = "accepted deviation on node1: No FIPS mode (Gideon, review by 2999-12-31)"

    def test_it_is_shown_apart_with_its_reason_and_never_as_a_pass(self):
        for declared in ("met", "gap"):
            rules = [rule(status=declared, tests=["stig: X-1"])]
            results = {"stig: X-1": self.SAID}
            with self.subTest(declared):
                table = scorecard.summary([("Guide", rules)], results, lint_passed=True)
                self.assertIn("| Guide | high | 0 | 1 | 0 | 0 | 0 | 0 | 1 |", table)
                section = scorecard.report("Guide", rules, results, lint_passed=True)
                self.assertIn(f"| X-1 | stig: X-1: {self.SAID} |", section)
                self.assertNotIn("did not pass", section)

    def test_another_proof_that_fails_wins_over_the_deviation(self):
        rules = [rule(tests=["stig: X-1", "check: other"])]
        results = {"stig: X-1": self.SAID, "check: other": "failed"}
        table = scorecard.summary([("Guide", rules)], results, lint_passed=True)
        self.assertIn("| Guide | high | 0 | 0 | 0 | 1 | 0 | 0 | 1 |", table)

    def test_a_partial_rule_stays_partial(self):
        rules = [rule(status="partial", tests=["stig: X-1"])]
        table = scorecard.summary([("Guide", rules)], {"stig: X-1": self.SAID}, True)
        self.assertIn("| Guide | high | 0 | 0 | 1 | 0 | 0 | 0 | 1 |", table)

    def test_a_lint_rule_that_did_not_run_blocks_the_deviation(self):
        rules = [rule(tests=["stig: X-1"], lint=["a"])]
        table = scorecard.summary([("Guide", rules)], {"stig: X-1": self.SAID}, False)
        self.assertIn("| Guide | high | 0 | 0 | 0 | 1 | 0 | 0 | 1 |", table)

    def test_a_deviation_past_its_review_date_is_no_longer_accepted(self):
        rules = [rule(status="gap", tests=["stig: X-1"])]
        results = {"stig: X-1": self.SAID.replace("2999-12-31", "2020-01-01")}
        table = scorecard.summary([("Guide", rules)], results, lint_passed=True)
        self.assertIn("| Guide | high | 0 | 0 | 1 | 0 | 0 | 0 | 1 |", table)

    def test_a_failure_in_another_input_wins_over_the_deviation(self):
        results = {"a": self.SAID, "b": "failed on node2"}
        scorecard.merge(results, {"a": "failed on node2", "b": self.SAID})
        self.assertEqual(results, {"a": "failed on node2", "b": "failed on node2"})


if __name__ == "__main__":
    unittest.main()
