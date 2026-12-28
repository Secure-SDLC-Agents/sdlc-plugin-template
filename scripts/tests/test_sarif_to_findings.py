"""Tests for sarif_to_findings.py. Run: python3 -m unittest discover -s scripts/tests"""
from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import sarif_to_findings as s2f  # noqa: E402

FIXTURE = HERE / "fixtures" / "sample.sarif"
CLAUDE_SECURITY = HERE / "fixtures" / "claude-security.sarif"
ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-F-[0-9a-f]{12}$")


def load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def sarif(*results: dict, rule: Optional[dict] = None, tool: str = "scanner") -> dict:
    """A SARIF document with one run, one rule (id "r1" unless `rule` says otherwise) and `results`."""
    rule = {"id": "r1", "shortDescription": {"text": "A rule"}, **(rule or {})}
    full = [
        {
            "ruleId": rule["id"],
            "message": {"text": f"message {number}"},
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "a.ts"}, "region": {"startLine": number}}}
            ],
            **result,
        }
        for number, result in enumerate(results, start=1)
    ]
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": [rule]}}, "results": full}]}


def convert_one(result: dict, rule: Optional[dict] = None, control_map: Optional[dict] = None) -> dict:
    findings = s2f.convert(sarif(result, rule=rule), "APPSEC", control_map)
    assert len(findings) == 1, findings
    return findings[0]


class ConvertTests(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = s2f.merge(
            s2f.convert(
                load_fixture(),
                "APPSEC",
                {"javascript.express.*": "APPSEC-012"},
                base_dir=Path("/workspace/app"),
                today="2026-12-02",
            )
        )
        self.by_rule = {f["source"]["rule_id"]: f for f in self.findings}

    def test_duplicates_are_dropped_and_suppressed_results_are_kept(self) -> None:
        self.assertEqual(len(self.findings), 4)
        self.assertEqual(sum("Suppressed TODO" in finding["evidence"] for finding in self.findings), 1)

    def test_security_severity_score_wins_over_level(self) -> None:
        self.assertEqual(self.by_rule["javascript.express.security.audit.express-sqli"]["severity"], "high")

    def test_rule_default_level_is_used_when_result_has_none(self) -> None:
        self.assertEqual(self.by_rule["generic.style.todo"]["severity"], "low")

    def test_missing_level_defaults_to_warning(self) -> None:
        self.assertEqual(self.by_rule["generic-api-key"]["severity"], "medium")

    def test_snippets_never_leak(self) -> None:
        dumped = json.dumps(self.findings)
        self.assertNotIn("FAKE-SNIPPET-VALUE-MUST-NOT-LEAK", dumped)
        self.assertNotIn("SELECT * FROM users", dumped)

    def test_ids_are_stable_fingerprints(self) -> None:
        for finding in self.findings:
            self.assertRegex(finding["id"], ID_RE)
        again = s2f.merge(s2f.convert(load_fixture(), "APPSEC", base_dir=Path("/workspace/app")))
        self.assertEqual([f["id"] for f in again], [f["id"] for f in self.findings])

    def test_paths_are_relative_and_normalised(self) -> None:
        self.assertEqual(self.by_rule["generic-api-key"]["location"]["path"], "config/settings.ts")
        self.assertEqual(self.by_rule["generic.style.todo"]["location"]["path"], "src/app.ts")
        sqli = self.by_rule["javascript.express.security.audit.express-sqli"]["location"]
        self.assertEqual(sqli, {"path": "src/routes/users.ts", "line": 42, "end_line": 44})

    def test_cwe_help_uri_and_control_mapping(self) -> None:
        sqli = self.by_rule["javascript.express.security.audit.express-sqli"]
        self.assertIn("CWE-89", sqli["references"])
        self.assertIn("https://example.invalid/rules/express-sqli", sqli["references"])
        self.assertEqual(sqli["control"], "APPSEC-012")
        self.assertNotIn("control", self.by_rule["generic-api-key"])

    def test_confidence_and_tool_version(self) -> None:
        sqli = self.by_rule["javascript.express.security.audit.express-sqli"]
        self.assertEqual(sqli["confidence"], "high")
        self.assertEqual(sqli["source"]["version"], "1.99.0")
        self.assertEqual(self.by_rule["generic-api-key"]["confidence"], "medium")

    def test_sorted_by_severity(self) -> None:
        order = [s2f.SEVERITY_ORDER.index(f["severity"]) for f in self.findings]
        self.assertEqual(order, sorted(order))

    def test_rejects_non_sarif(self) -> None:
        with self.assertRaises(s2f.InputError):
            s2f.convert({"hello": "world"}, "APPSEC")

    def test_severity_bands(self) -> None:
        self.assertEqual(s2f.severity_from_score(9.0), "critical")
        self.assertEqual(s2f.severity_from_score(7.0), "high")
        self.assertEqual(s2f.severity_from_score(4.0), "medium")
        self.assertEqual(s2f.severity_from_score(0.1), "low")
        self.assertEqual(s2f.severity_from_score(0.0), "info")


class KindTests(unittest.TestCase):
    def test_results_that_are_not_a_failure_are_skipped(self) -> None:
        for kind in ("pass", "notApplicable", "informational"):
            with self.subTest(kind):
                self.assertEqual(s2f.convert(sarif({"kind": kind, "level": "none"}, {"kind": kind}), "APPSEC"), [])

    def test_fail_missing_and_unknown_kinds_are_findings(self) -> None:
        # An unknown kind is not proof that the check passed.
        for result in ({"kind": "fail"}, {}, {"kind": "Pass"}, {"kind": "something-new"}, {"kind": ["pass"]}):
            with self.subTest(result):
                finding = convert_one({"level": "error", **result})
                self.assertEqual((finding["severity"], finding["confidence"]), ("high", "medium"))
                self.assertNotIn("did not decide", finding["evidence"])

    def test_open_and_review_stay_findings_with_low_confidence(self) -> None:
        rule = {"properties": {"precision": "very-high"}}
        for kind in ("open", "review"):
            with self.subTest(kind):
                finding = convert_one({"kind": kind, "level": "none"}, rule)
                self.assertEqual((finding["status"], finding["confidence"]), ("open", "low"))
                self.assertIn(f"did not decide whether this is a problem (kind: {kind})", finding["evidence"])

    def test_severity_of_an_undecided_result(self) -> None:
        # SARIF makes the level of these results "none", which is not a rating. The rule's default is.
        default_error = {"defaultConfiguration": {"level": "error"}}
        self.assertEqual(convert_one({"kind": "review", "level": "none"}, default_error)["severity"], "high")
        self.assertEqual(convert_one({"kind": "review"}, default_error)["severity"], "high")
        self.assertEqual(convert_one({"kind": "open", "level": "none"})["severity"], "medium")
        # zizmor reports its informational findings as kind "review" with level "note".
        self.assertEqual(convert_one({"kind": "review", "level": "note"}, default_error)["severity"], "low")

    def test_level_none_of_a_failure_is_still_info(self) -> None:
        self.assertEqual(convert_one({"level": "none"})["severity"], "info")


class SuppressionTests(unittest.TestCase):
    def test_a_suppressed_result_stays_an_open_finding(self) -> None:
        for suppression in ({"kind": "inSource"}, {"kind": "external", "status": "accepted"}):
            with self.subTest(suppression):
                finding = convert_one({"level": "error", "suppressions": [suppression]})
                self.assertEqual((finding["severity"], finding["status"]), ("high", "open"))
                self.assertIn("Suppressed in the code or the tool", finding["evidence"])

    def test_no_note_without_a_suppression(self) -> None:
        for result in ({}, {"suppressions": []}, {"suppressions": None}):
            with self.subTest(result):
                self.assertNotIn("Suppressed", convert_one(result)["evidence"])

    def test_a_result_that_is_gone_since_the_baseline_is_skipped(self) -> None:
        self.assertEqual(s2f.convert(sarif({"baselineState": "absent"}), "APPSEC"), [])


class ClaudeSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        document = json.loads(CLAUDE_SECURITY.read_text(encoding="utf-8"))
        self.by_name = {}
        for finding in s2f.convert(document, "APPSEC"):
            name = next(word for word in finding["evidence"].split() if re.fullmatch(r"(new|old|unknown)-\w+:", word))
            self.by_name[name.rstrip(":")] = finding

    def rating(self, name: str) -> tuple:
        return self.by_name[name]["severity"], self.by_name[name]["confidence"]

    def test_severity_and_confidence_come_from_the_property_bag(self) -> None:
        self.assertEqual(self.rating("new-critical"), ("critical", "high"))
        self.assertEqual(self.rating("new-high"), ("high", "low"))

    def test_unknown_values_are_ignored(self) -> None:
        self.assertEqual(self.rating("unknown-values"), ("high", "medium"))
        for bag in (None, "CRITICAL", ["CRITICAL"], {}, {"severity": None}, {"severity": ["CRITICAL"]}):
            with self.subTest(bag):
                finding = convert_one({"level": "error", "properties": {"claudeSecurityPlugin": bag}})
                self.assertEqual((finding["severity"], finding["confidence"]), ("high", "medium"))

    def test_one_valid_value_is_enough(self) -> None:
        finding = convert_one({"properties": {"claudeSecurityPlugin": {"severity": "LOW", "confidence": "sure"}}})
        self.assertEqual((finding["severity"], finding["confidence"]), ("low", "medium"))

    def test_older_finding_keeps_its_severity_and_says_so(self) -> None:
        old = self.by_name["old-critical"]
        self.assertEqual(self.rating("old-critical"), ("critical", "medium"))
        self.assertEqual(old["status"], "open")
        self.assertIn("Older than the scanned change.", old["evidence"])
        self.assertNotIn("Older than", self.by_name["new-critical"]["evidence"])

    def test_older_finding_without_a_known_severity_is_not_low(self) -> None:
        # Its level "note" stands for its age, so it says nothing about the severity.
        self.assertEqual(self.rating("old-unrated"), ("medium", "medium"))

    def test_only_true_marks_an_older_finding(self) -> None:
        for value in (False, None, "true", 1):
            with self.subTest(value):
                bag = {"severity": "HIGH", "older_than_the_change": value}
                finding = convert_one({"properties": {"claudeSecurityPlugin": bag}})
                self.assertNotIn("Older than", finding["evidence"])

    def test_age_survives_a_long_message(self) -> None:
        bag = {"severity": "HIGH", "older_than_the_change": True}
        finding = convert_one({"message": {"text": "x" * 5000}, "properties": {"claudeSecurityPlugin": bag}})
        self.assertIn("Older than the scanned change.", finding["evidence"])
        self.assertEqual(len(finding["evidence"]), 1000)


class ConfidenceTests(unittest.TestCase):
    @staticmethod
    def zizmor(value: object, **result: object) -> dict:
        return {"level": "warning", "properties": {"zizmor/confidence": value}, **result}

    def test_zizmor_confidence_is_read_from_the_result(self) -> None:
        for value, expected in (("High", "high"), ("Medium", "medium"), ("Low", "low")):
            with self.subTest(value):
                finding = convert_one(self.zizmor(value))
                self.assertEqual((finding["severity"], finding["confidence"]), ("medium", expected))

    def test_zizmor_confidence_wins_over_the_precision_of_the_rule(self) -> None:
        rule = {"properties": {"precision": "very-high"}}
        self.assertEqual(convert_one(self.zizmor("Low"), rule)["confidence"], "low")

    def test_unknown_zizmor_confidence_falls_back_to_the_rule(self) -> None:
        rule = {"properties": {"precision": "high"}}
        for value in (None, "Certain", 3, ["High"], {}):
            with self.subTest(value):
                self.assertEqual(convert_one(self.zizmor(value))["confidence"], "medium")
                self.assertEqual(convert_one(self.zizmor(value), rule)["confidence"], "high")

    def test_semgrep_confidence_comes_from_the_tag(self) -> None:
        for tag, expected in (("LOW CONFIDENCE", "low"), ("MEDIUM CONFIDENCE", "medium"), ("HIGH CONFIDENCE", "high")):
            with self.subTest(tag):
                rule = {"properties": {"precision": "very-high", "tags": ["CWE-78: OS Command Injection", tag, "security"]}}
                self.assertEqual(convert_one({"level": "error"}, rule)["confidence"], expected)

    def test_other_tags_leave_the_precision(self) -> None:
        for tags in (None, [], ["security"], ["NO CONFIDENCE"], ["LOW CONFIDENCE RULES"], [7]):
            with self.subTest(tags):
                rule = {"properties": {"precision": "very-high", "tags": tags}}
                self.assertEqual(convert_one({"level": "error"}, rule)["confidence"], "high")

    def test_an_undecided_result_stays_low(self) -> None:
        self.assertEqual(convert_one(self.zizmor("High", kind="review", level="note"))["confidence"], "low")


class SeverityOverrideTests(unittest.TestCase):
    MD5 = {"id": "javascript.audit.md5-password", "defaultConfiguration": {"level": "warning"}}

    def test_entry_can_set_control_and_severity(self) -> None:
        control_map = {"*.md5-password": {"control": "APPSEC-007", "severity": "critical"}}
        finding = convert_one({}, self.MD5, control_map)
        self.assertEqual((finding["severity"], finding["control"]), ("critical", "APPSEC-007"))
        self.assertIn("The control map sets this rule to critical; the tool rated it medium.", finding["evidence"])

    def test_first_match_wins_for_each_value_separately(self) -> None:
        control_map = {
            "*.md5-*": {"severity": "high"},
            "javascript.*": "APPSEC-001",
            "*": {"control": "APPSEC-002", "severity": "low"},
        }
        finding = convert_one({}, self.MD5, control_map)
        self.assertEqual((finding["severity"], finding["control"]), ("high", "APPSEC-001"))

    def test_override_wins_over_every_rating_of_the_tool(self) -> None:
        rule = {"properties": {"security-severity": "9.8"}}
        bag = {"claudeSecurityPlugin": {"severity": "CRITICAL"}}
        for result in ({"level": "error"}, {"properties": bag}):
            with self.subTest(result):
                self.assertEqual(convert_one(result, rule, {"r1": {"severity": "low"}})["severity"], "low")

    def test_no_note_when_nothing_changes(self) -> None:
        self.assertNotIn("control map", convert_one({}, self.MD5, {"*": {"severity": "medium"}})["evidence"])
        self.assertNotIn("control map", convert_one({}, self.MD5, {"*": "APPSEC-001"})["evidence"])

    def test_override_does_not_change_the_id(self) -> None:
        plain = convert_one({}, self.MD5)
        self.assertEqual(convert_one({}, self.MD5, {"*": {"severity": "high"}})["id"], plain["id"])


class IdTests(unittest.TestCase):
    """An id stands for the flagged code, because an exception in .sdlc/exceptions.yaml names it."""

    SECRET = "FAKE-VALUE-MUST-NOT-LEAK"

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name).resolve() / "app"
        self.folder.mkdir()

    def ids(self, text: Optional[str], *lines: int, **result: object) -> list:
        """The id of a result on each of `lines` of a.ts, which holds `text`."""
        if text is not None:
            (self.folder / "a.ts").write_text(text, encoding="utf-8")
        results = [self.at(line, **result) for line in lines]
        return [f["id"] for f in s2f.convert(sarif(*results), "APPSEC", source_dir=self.folder)]

    @staticmethod
    def at(line: int, end: Optional[int] = None, uri: str = "a.ts", **result: object) -> dict:
        region = {"startLine": line, **({"endLine": end} if end else {})}
        return {"locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}], **result}

    def test_moved_or_reindented_code_keeps_its_id(self) -> None:
        before = self.ids("run(input);\n", 1)
        self.assertEqual(self.ids("// new\n// new\n    run(input);\r\n", 3), before)

    def test_changed_code_gets_another_id(self) -> None:
        before = self.ids(f'const key = "{self.SECRET}";\n', 1)
        self.assertNotEqual(self.ids('const key = "another value";\n', 1), before)

    def test_every_flagged_line_counts(self) -> None:
        before = self.ids("run(\n  one\n);\n", 1, end=3)
        self.assertNotEqual(self.ids("run(\n  two\n);\n", 1, end=3), before)

    def test_equal_code_on_several_lines_is_numbered(self) -> None:
        one = self.ids("run(input);\n", 1)
        two = self.ids("run(input);\nrun(input);\n", 2, 1)
        self.assertEqual(len(set(two)), 2)
        self.assertEqual(two[1:], one)  # by line, not by the order in the report

    def test_the_same_line_twice_is_one_finding(self) -> None:
        self.assertEqual(len(set(self.ids("run(a); run(b);\n", 1, 1))), 1)

    def test_a_line_hash_of_the_tool_wins(self) -> None:
        own = {"partialFingerprints": {"primaryLocationLineHash": "abc:1"}}
        self.assertEqual(len(set(self.ids("one\ntwo\n", 1, 2, **own))), 1)
        other = {"partialFingerprints": {"primaryLocationLineHash": "def:1"}}
        self.assertNotEqual(self.ids("one\n", 1, **own), self.ids("one\n", 1, **other))
        for unusable in ({}, {"primaryLocationLineHash": ""}, {"primaryLocationLineHash": 7}):
            with self.subTest(unusable):
                self.assertEqual(self.ids("one\n", 1, partialFingerprints=unusable), self.ids("one\n", 1))

    def test_the_line_counts_when_the_code_cannot_be_read(self) -> None:
        self.assertEqual(len(set(self.ids(None, 1, 2))), 2)  # no such file
        self.assertEqual(len(set(self.ids("one line", 8, 9))), 2)  # the file is shorter

    def test_a_result_without_a_line_has_a_stable_id(self) -> None:
        whole_file = {"locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.ts"}}}]}
        ids = [f["id"] for text in ("one", "two") for f in self.convert_with(text, whole_file, whole_file)]
        self.assertEqual(len(ids), 4)
        self.assertEqual(len(set(ids)), 1)

    def convert_with(self, text: str, *results: dict) -> list:
        (self.folder / "a.ts").write_text(text, encoding="utf-8")
        return s2f.convert(sarif(*results), "APPSEC", source_dir=self.folder)

    def test_only_files_inside_the_folder_are_read(self) -> None:
        outside = self.folder.parent / "outside.ts"
        (self.folder / "link.ts").symlink_to(outside)
        for uri in ("../outside.ts", "link.ts", outside.as_uri(), "bad\0name.ts", "a" * 5000):
            with self.subTest(uri[:40]):
                ids = []
                for text in ("one", "two"):
                    outside.write_text(text, encoding="utf-8")
                    ids += [f["id"] for f in s2f.convert(sarif(self.at(1, uri=uri)), "APPSEC", source_dir=self.folder)]
                self.assertEqual(ids[0], ids[1])

    def test_the_code_is_only_hashed(self) -> None:
        findings = self.convert_with(f'const key = "{self.SECRET}";\n', self.at(1))
        self.assertNotIn(self.SECRET, json.dumps(findings))

    def test_the_command_reads_the_current_folder(self) -> None:
        report = self.folder.parent / "report.sarif"
        report.write_text(json.dumps(sarif(self.at(2))), encoding="utf-8")
        (self.folder / "a.ts").write_text("// new\nrun(input);\n", encoding="utf-8")
        previous, out = Path.cwd(), io.StringIO()
        os.chdir(self.folder)
        self.addCleanup(os.chdir, previous)
        with redirect_stdout(out):
            self.assertEqual(s2f.main(["--domain", "APPSEC", str(report)]), 0)
        self.assertEqual([f["id"] for f in json.loads(out.getvalue())["findings"]], self.ids("run(input);\n", 1))


class TitleTests(unittest.TestCase):
    PLACEHOLDER = {"id": "js.md5", "name": "js.md5", "shortDescription": {"text": "Semgrep Finding: js.md5"}}

    def test_semgrep_placeholder_is_replaced_by_the_message(self) -> None:
        finding = convert_one({"message": {"text": "MD5 is used\n as a password hash."}}, self.PLACEHOLDER)
        self.assertEqual(finding["title"], "MD5 is used as a password hash.")

    def test_long_message_is_shortened_to_the_schema_limit(self) -> None:
        schema = json.loads((HERE.parents[1] / "schemas" / "findings.schema.json").read_text(encoding="utf-8"))
        limit = schema["$defs"]["finding"]["properties"]["title"]["maxLength"]
        title = convert_one({"message": {"text": "word " * 200}}, self.PLACEHOLDER)["title"]
        self.assertLessEqual(len(title), limit)
        self.assertTrue(title.startswith("word word") and title.endswith("…"))

    def test_placeholder_without_a_message_falls_back_to_the_rule(self) -> None:
        self.assertEqual(convert_one({"message": {}}, self.PLACEHOLDER)["title"], "js.md5")

    def test_real_short_description_stays_the_title(self) -> None:
        self.assertEqual(convert_one({})["title"], "A rule")


class MergeTests(unittest.TestCase):
    def test_the_most_severe_duplicate_is_kept(self) -> None:
        def rated(severity: str, confidence: str) -> dict:
            bag = {"severity": severity, "confidence": confidence}
            return convert_one({"properties": {"claudeSecurityPlugin": bag}})

        low, unsure, sure = rated("LOW", "high"), rated("CRITICAL", "low"), rated("CRITICAL", "high")
        self.assertEqual(len({low["id"], unsure["id"], sure["id"]}), 1)
        for order in ([low, unsure, sure], [sure, unsure, low], [unsure, low, sure]):
            self.assertEqual(s2f.merge(order), [sure])


class CliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = s2f.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_document_shape(self) -> None:
        code, out, _ = self.run_cli("--domain", "APPSEC", "--producer", "appsec", str(FIXTURE))
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["schema"], "sdlc-findings/v1")
        self.assertEqual(doc["producer"]["name"], "appsec")
        self.assertRegex(doc["generated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(len(doc["findings"]), 4)

    def test_fail_on_threshold(self) -> None:
        self.assertEqual(self.run_cli("--domain", "APPSEC", "--fail-on", "high", str(FIXTURE))[0], 1)
        self.assertEqual(self.run_cli("--domain", "APPSEC", "--fail-on", "critical", str(FIXTURE))[0], 0)

    def test_bad_inputs_exit_2(self) -> None:
        self.assertEqual(self.run_cli("--domain", "appsec", str(FIXTURE))[0], 2)
        self.assertEqual(self.run_cli("--domain", "APPSEC", "/nonexistent/report.sarif")[0], 2)
        with tempfile.TemporaryDirectory() as tmp:
            bad_map = Path(tmp) / "map.json"
            bad_map.write_text(json.dumps({"rules": {"*": "NOT-A-CONTROL"}}))
            code, _, err = self.run_cli("--domain", "APPSEC", "--control-map", str(bad_map), str(FIXTURE))
            self.assertEqual(code, 2)
            self.assertIn("invalid control id", err)

    def test_control_map_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "map.json"

            def run(entry: object) -> tuple:
                path.write_text(json.dumps({"rules": {"generic-api-key": entry}}), encoding="utf-8")
                options = ("--control-map", str(path), "--fail-on", "critical")
                return self.run_cli("--domain", "APPSEC", *options, str(FIXTURE))

            self.assertEqual(run("APPSEC-001")[0], 0)
            self.assertEqual(run({"control": "APPSEC-001"})[0], 0)
            code, out, _ = run({"severity": "critical"})
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["findings"][0]["severity"], "critical")
            # A mistake in the map must not silently leave a severity as it was.
            for entry, problem in (
                ({"severity": "CRITICAL"}, "invalid severity"),
                ({"severity": None}, "invalid severity"),
                ({"control": "nope", "severity": "high"}, "invalid control id"),
                ({"control": "APPSEC-001", "severty": "high"}, "must be a control id or an object"),
                ({}, "must be a control id or an object"),
                (7, "must be a control id or an object"),
            ):
                with self.subTest(entry):
                    code, _, err = run(entry)
                    self.assertEqual(code, 2)
                    self.assertIn(problem, err)


class OutputTests(unittest.TestCase):
    """--output writes only .sdlc/findings/<name>.json inside the current folder."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.project = self.root / "project"
        self.outside = self.root / "outside"
        self.project.mkdir()
        self.outside.mkdir()
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.project)
        self.folder = self.project / ".sdlc" / "findings"

    def write(self, output: object) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = s2f.main(["--domain", "APPSEC", "--output", str(output), str(FIXTURE)])
        return code, out.getvalue(), err.getvalue()

    def files(self) -> list:
        return sorted(str(path.relative_to(self.root)) for path in self.root.rglob("*") if not path.is_dir())

    def assert_rejected(self, output: object) -> None:
        before = self.files()
        code, _, err = self.write(output)
        self.assertEqual(code, 2, output)
        self.assertIn("error:", err)
        self.assertEqual(self.files(), before)

    def test_writes_and_replaces_a_findings_file(self) -> None:
        for output in (".sdlc/findings/appsec.json", "./.sdlc/findings/appsec.json", self.folder / "appsec.json"):
            with self.subTest(output):
                code, out, err = self.write(output)
                self.assertEqual((code, out, err), (0, "", ""))
                self.assertEqual(json.loads((self.folder / "appsec.json").read_text())["schema"], "sdlc-findings/v1")
        self.assertEqual(self.files(), ["project/.sdlc/findings/appsec.json"])  # no temporary file is left

    def test_rejects_paths_outside_the_findings_folder(self) -> None:
        self.folder.mkdir(parents=True)
        for output in (
            "findings.json",
            ".sdlc/state.json",
            ".claude/settings.json",
            self.outside / "findings.json",
            self.outside / ".sdlc" / "findings" / "appsec.json",
            "../outside/findings.json",
            ".sdlc/findings/../../../outside/findings.json",
            ".sdlc/findings/../profile.json",
        ):
            with self.subTest(output):
                self.assert_rejected(output)

    def test_rejects_names_the_gate_does_not_read(self) -> None:
        # sdlc-gate reads .sdlc/findings/*.json: a file elsewhere would be missed without a word.
        for output in (".sdlc/findings", ".sdlc/findings/appsec.txt", ".sdlc/findings/nested/appsec.json"):
            with self.subTest(output):
                self.assert_rejected(output)

    def test_rejects_the_findings_file_of_sdlc_core(self) -> None:
        # sdlc-gate never lets sdlc.json block. On macOS SDLC.json is the same file.
        for name in ("sdlc.json", "SDLC.json"):
            with self.subTest(name):
                self.assert_rejected(f".sdlc/findings/{name}")
        self.folder.mkdir(parents=True, exist_ok=True)
        core = self.folder / "sdlc.json"
        core.write_text("core's own findings", encoding="utf-8")
        for name in ("sdlc.json", "SDLC.json"):
            with self.subTest(name, exists=True):
                self.assert_rejected(f".sdlc/findings/{name}")
                self.assertIn("belongs to sdlc-core", self.write(f".sdlc/findings/{name}")[2])
                self.assertEqual(core.read_text(encoding="utf-8"), "core's own findings")

    def test_rejects_a_symbolic_link_as_the_file(self) -> None:
        self.folder.mkdir(parents=True)
        victim = self.outside / "victim.json"
        victim.write_text("untouched", encoding="utf-8")
        (self.folder / "appsec.json").symlink_to(victim)
        (self.folder / "dangling.json").symlink_to(self.outside / "new.json")
        self.assert_rejected(".sdlc/findings/appsec.json")
        self.assert_rejected(".sdlc/findings/dangling.json")
        self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")

    def test_rejects_a_symbolic_link_as_a_folder(self) -> None:
        (self.outside / "findings").mkdir()
        (self.project / ".sdlc").symlink_to(self.outside)
        self.assert_rejected(".sdlc/findings/appsec.json")
        (self.project / ".sdlc").unlink()
        (self.project / ".sdlc").mkdir()
        self.folder.symlink_to(self.outside / "findings")
        self.assert_rejected(".sdlc/findings/appsec.json")

    def test_a_folder_that_cannot_be_used_is_an_error(self) -> None:
        (self.project / ".sdlc").write_text("a file, not a folder", encoding="utf-8")
        self.assert_rejected(".sdlc/findings/appsec.json")


if __name__ == "__main__":
    unittest.main()
