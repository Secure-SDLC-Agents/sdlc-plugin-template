#!/usr/bin/env python3
"""Convert SARIF 2.1.0 scanner output into SDLC findings (schema sdlc-findings/v1).

Usage:
  sarif_to_findings.py --domain APPSEC [--producer NAME] [--control-map MAP.json]
                       [--base-dir DIR] [--output .sdlc/findings/NAME.json] [--fail-on SEVERITY]
                       REPORT.sarif [REPORT.sarif ...]

Design rules (ADR-0003):
  * Python 3.9+, standard library only.
  * Never copies code snippets out of SARIF: secret scanners such as gitleaks put the
    secret value in the snippet. Evidence is built from the rule id and message only.
  * Finding ids are stable fingerprints, so the same issue keeps its id across runs, also when the
    code above it moves. See "Ids" below.

Which results become findings (SARIF `kind`, default `fail`):
  * `pass`, `notApplicable` and `informational` say that there is no problem: skipped.
  * `open` and `review` say that the tool could not decide. They stay findings, because "not
    decided" is not "passed": status open, confidence low, and the evidence says so.
  * A kind we do not know is treated as `fail`.
  * A suppressed result (`suppressions`, for example from a `nosemgrep` comment) stays a finding, and
    its evidence says so. Only .sdlc/exceptions.yaml accepts a risk: it has an owner and an end date.
  * A result that is gone since the baseline (`baselineState: absent`) is skipped.

Severity, first match wins:
  1. the control map;
  2. `properties.claudeSecurityPlugin.severity` (Anthropic's claude-security plugin);
  3. `security-severity`, a CVSS-style score;
  4. the result's `level`, then the rule's default level, then `warning`. The result's level is
     left out when it is not a rating: `none` on an undecided result, and any level on a
     claude-security finding that is older than the scanned change (always `note`).
Such an older finding stays open, and its evidence says that it is older than the change.

Confidence, first match wins:
  1. `low` when the tool could not decide;
  2. `properties.claudeSecurityPlugin.confidence`;
  3. `properties["zizmor/confidence"]` (zizmor);
  4. the rule's tag `LOW CONFIDENCE`, `MEDIUM CONFIDENCE` or `HIGH CONFIDENCE` (Semgrep, which gives
     every rule the precision `very-high`);
  5. the rule's `precision`, then `medium`.

The control map is a JSON object {"rules": {"<rule-id glob>": <entry>}}. An entry is a control
id, or an object with `control`, `severity` or both. The first matching glob that sets a value
wins, separately for each of the two.

Ids are sha256(tool|rule|path|title|n|code), cut to 12 hex characters. An exception names an id, so
the id stands for the code that the owner accepted:
  * `code` is the flagged text (its lines joined, white space collapsed, 200 characters), read from the
    file in the current folder. It never leaves this script, except inside the hash.
  * `n` is 1, 2, ... when the same text is flagged on several lines of one file.
  * A result with `partialFingerprints.primaryLocationLineHash` uses that value as `code`, and `n` is 1.
    CodeQL sets it, and a caller can set it for text that is not in the current files (git history).
  * The line number is `code` only when the text cannot be read.

--output writes only .sdlc/findings/<name>.json inside the current folder, because sdlc-gate
reads nothing else and commands may pre-approve this helper. It refuses the name sdlc.json: that
file belongs to sdlc-core, and sdlc-gate never lets its findings block.

Exit codes: 0 = converted (and nothing at or above --fail-on), 1 = findings at or above
--fail-on, 2 = usage, input or output error.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import unquote, urlparse

SCHEMA = "sdlc-findings/v1"
PRODUCER_VERSION = "0.1.0"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
CONFIDENCE_ORDER = ("high", "medium", "low")
NO_PROBLEM_KINDS = ("pass", "notApplicable", "informational")
UNDECIDED_KINDS = ("open", "review")
CLAUDE_SECURITY_SEVERITIES = ("critical", "high", "medium", "low")
CORE_FINDINGS_NAME = "sdlc.json"  # written by sdlc-core; sdlc-gate never lets it block
LINE_HASH = "primaryLocationLineHash"  # SARIF partialFingerprints: a tool's own hash of the flagged text
SEMGREP_PLACEHOLDER = "Semgrep Finding: "  # Semgrep CE's shortDescription: this and the rule id
LEVEL_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
PRECISION_TO_CONFIDENCE = {"very-high": "high", "high": "high", "medium": "medium", "low": "low"}
CONFIDENCE_TAG_RE = re.compile(r"^(HIGH|MEDIUM|LOW) CONFIDENCE$")
CONTROL_RE = re.compile(r"^(CORE|ARCH|APPSEC|TEST|CICD|IAC|CLOUD|NET|HARD|QA|REL|SRE|AI|GRC)-[0-9]{3}$")
DOMAIN_RE = re.compile(r"^[A-Z][A-Z0-9]*$")
CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
MAX_TITLE = 200
MAX_EVIDENCE = 1000
MAX_REMEDIATION = 2000
MAX_CODE = 200
MAX_SOURCE_BYTES = 5_000_000

# Rule-id glob -> control id, or {"control": ..., "severity": ...} with at least one of the two.
ControlMap = Dict[str, Union[str, Dict[str, str]]]


class InputError(Exception):
    """Raised for unreadable or invalid input, and for an output path we do not write to."""


def severity_from_score(score: float) -> str:
    """Map a CVSS-style score (SARIF security-severity) to a qualitative band."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _text(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("text") or value.get("markdown") or ""
    return " ".join(str(value or "").split())


def _truncate(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


def _rules_by_id(run: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    tool = run.get("tool") or {}
    components = [tool.get("driver") or {}] + list(tool.get("extensions") or [])
    rules: Dict[str, Dict[str, Any]] = {}
    for component in components:
        for rule in component.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules[rule["id"]] = rule
    return rules


def _rule_for(result: Dict[str, Any], run: Dict[str, Any], rules: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    rule_id = result.get("ruleId") or (result.get("rule") or {}).get("id")
    if rule_id and rule_id in rules:
        return rules[rule_id]
    index = result.get("ruleIndex")
    driver_rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
    if isinstance(index, int) and 0 <= index < len(driver_rules):
        return driver_rules[index]
    return {"id": rule_id} if rule_id else {}


def _claude_security(result: Dict[str, Any]) -> Dict[str, Any]:
    """The property bag of Anthropic's claude-security plugin, or {} for any other tool."""
    bag = (result.get("properties") or {}).get("claudeSecurityPlugin")
    return bag if isinstance(bag, dict) else {}


def _rating(value: Any, allowed: Sequence[str]) -> Optional[str]:
    """`value` in lower case when it is one of `allowed`; None for anything else."""
    rating = value.lower() if isinstance(value, str) else None
    return rating if rating in allowed else None


def _severity(result: Dict[str, Any], rule: Dict[str, Any], older: bool, undecided: bool) -> str:
    rated = _rating(_claude_security(result).get("severity"), CLAUDE_SECURITY_SEVERITIES)
    if rated:
        return rated
    props: Dict[str, Any] = {}
    props.update(rule.get("properties") or {})
    props.update(result.get("properties") or {})
    score = props.get("security-severity")
    if score is not None:
        try:
            return severity_from_score(float(score))
        except (TypeError, ValueError):
            pass
    level = result.get("level")
    if older or (undecided and level == "none"):
        level = None  # it states the age, or that nothing was decided, and not a severity
    level = level or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return LEVEL_TO_SEVERITY.get(level, "medium")


def _confidence(result: Dict[str, Any], rule: Dict[str, Any], undecided: bool) -> str:
    if undecided:
        return "low"
    for value in (
        _claude_security(result).get("confidence"),
        (result.get("properties") or {}).get("zizmor/confidence"),
    ):
        rated = _rating(value, CONFIDENCE_ORDER)
        if rated:
            return rated
    props = rule.get("properties") or {}
    for tag in props.get("tags") or []:
        match = CONFIDENCE_TAG_RE.match(str(tag))
        if match:
            return match.group(1).lower()
    return PRECISION_TO_CONFIDENCE.get(str(props.get("precision", "")).lower(), "medium")


def _title(rule: Dict[str, Any], rule_id: str, message: str) -> str:
    description = _text(rule.get("shortDescription"))
    if description.startswith(SEMGREP_PLACEHOLDER):
        description = message
    return _truncate(description or str(rule.get("name") or "") or message or rule_id, MAX_TITLE)


def _relative_path(uri: str, base_dir: Path) -> str:
    if not uri:
        return "(unknown)"
    parsed = urlparse(uri)
    path = unquote(parsed.path) if parsed.scheme == "file" else unquote(uri)
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            return candidate.as_posix()
    relative = candidate.as_posix()  # pathlib already drops a leading "./"
    return relative if relative not in ("", ".") else "(unknown)"


def _location(result: Dict[str, Any], base_dir: Path) -> Dict[str, Any]:
    locations = result.get("locations") or []
    physical = (locations[0].get("physicalLocation") or {}) if locations else {}
    artifact = physical.get("artifactLocation") or {}
    region = physical.get("region") or {}
    location: Dict[str, Any] = {"path": _relative_path(str(artifact.get("uri") or ""), base_dir)}
    start = region.get("startLine")
    end = region.get("endLine")
    if isinstance(start, int) and start >= 1:
        location["line"] = start
        if isinstance(end, int) and end >= start:
            location["end_line"] = end
    return location


def _references(rule: Dict[str, Any], message: str) -> List[str]:
    refs: List[str] = []
    tags = (rule.get("properties") or {}).get("tags") or []
    for text in [*map(str, tags), _text(rule.get("fullDescription")), message]:
        for match in CWE_RE.findall(text):
            ref = match.upper()
            if ref not in refs:
                refs.append(ref)
    help_uri = rule.get("helpUri")
    if help_uri and help_uri not in refs:
        refs.append(str(help_uri))
    return refs


def _mapped(rule_id: str, control_map: ControlMap, key: str) -> Optional[str]:
    """The `key` ("control" or "severity") of the first matching entry that sets it."""
    for pattern, entry in control_map.items():
        value = ({"control": entry} if isinstance(entry, str) else entry).get(key)
        if value and fnmatch.fnmatchcase(rule_id, pattern):
            return value
    return None


class Sources:
    """The flagged text of the scanned files, read only inside one folder and only to be hashed."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder.resolve()
        self._files: Dict[str, Optional[List[str]]] = {}

    def _lines(self, path: str) -> Optional[List[str]]:
        if path not in self._files:
            lines = None
            with contextlib.suppress(OSError, ValueError, RuntimeError):  # no such file, or a path no file can have
                file = (self._folder / path).resolve()
                if self._folder in file.parents and file.is_file() and file.stat().st_size <= MAX_SOURCE_BYTES:
                    lines = file.read_bytes().decode("utf-8", "replace").split("\n")
            self._files[path] = lines
        return self._files[path]

    def code(self, location: Dict[str, Any]) -> str:
        """The text at `location`, or its line number when there is no such text."""
        start = location.get("line")
        if start is None:
            return ""
        lines = self._lines(location["path"])
        if lines is None or start > len(lines):
            return f"line {start}"
        return " ".join(" ".join(lines[start - 1 : location.get("end_line", start)]).split())[:MAX_CODE]


def fingerprint(domain: str, tool: str, rule_id: str, path: str, title: str, code: str, number: int) -> str:
    key = "|".join([tool, rule_id, path, title, str(number), code])
    return f"{domain}-F-{hashlib.sha256(key.encode('utf-8', 'surrogatepass')).hexdigest()[:12]}"


def _set_ids(domain: str, found: List[Tuple[Dict[str, Any], str, bool]]) -> None:
    """Set the id of each finding in `found`: (finding, code, whether `code` is the tool's own hash)."""
    keyed = []
    lines: Dict[Tuple[str, ...], Set[int]] = {}
    for finding, code, own_hash in found:
        source, location = finding["source"], finding["location"]
        key = (source["name"], source["rule_id"], location["path"], finding["title"], code)
        line = location.get("line", 0)
        lines.setdefault(key, set()).add(line)
        keyed.append((finding, key, line, own_hash))
    numbers = {(key, line): n for key, where in lines.items() for n, line in enumerate(sorted(where), start=1)}
    for finding, key, line, own_hash in keyed:
        finding["id"] = fingerprint(domain, *key, 1 if own_hash else numbers[key, line])


def convert(
    sarif: Dict[str, Any],
    domain: str,
    control_map: Optional[ControlMap] = None,
    base_dir: Optional[Path] = None,
    today: Optional[str] = None,
    source_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Return findings (dicts in sdlc-findings/v1 shape) for one SARIF document.

    `base_dir` makes absolute paths in the report relative; `source_dir` holds the scanned files.
    Both default to the current folder.
    """
    if not isinstance(sarif, dict) or not isinstance(sarif.get("runs"), list):
        raise InputError("not a SARIF document: missing 'runs' array")
    control_map = control_map or {}
    base_dir = base_dir or Path.cwd()
    today = today or dt.date.today().isoformat()
    sources = Sources(source_dir or Path.cwd())
    found: List[Tuple[Dict[str, Any], str, bool]] = []
    for run in sarif["runs"]:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = str(driver.get("name") or "unknown-tool")
        tool_version = driver.get("semanticVersion") or driver.get("version")
        rules = _rules_by_id(run)
        for result in run.get("results") or []:
            if result.get("baselineState") == "absent":
                continue
            kind = result.get("kind")
            if kind in NO_PROBLEM_KINDS:
                continue
            undecided = kind in UNDECIDED_KINDS
            older = _claude_security(result).get("older_than_the_change") is True
            rule = _rule_for(result, run, rules)
            rule_id = str(rule.get("id") or result.get("ruleId") or "unknown-rule")
            message = _text(result.get("message"))
            title = _title(rule, rule_id, message)
            location = _location(result, base_dir)
            tool_severity = _severity(result, rule, older, undecided)
            severity = _mapped(rule_id, control_map, "severity") or tool_severity
            # The notes come before the message, so shortening never drops them.
            evidence = [f"{tool_name} rule {rule_id}:"]
            if older:
                evidence.append("Older than the scanned change.")
            if undecided:
                evidence.append(f"The tool did not decide whether this is a problem (kind: {kind}); check it by hand.")
            if result.get("suppressions"):
                evidence.append("Suppressed in the code or the tool, which does not accept the risk.")
            if severity != tool_severity:
                evidence.append(f"The control map sets this rule to {severity}; the tool rated it {tool_severity}.")
            evidence.append(message or title)
            finding: Dict[str, Any] = {
                "id": "",  # set by _set_ids, which needs all findings
                "severity": severity,
                "confidence": _confidence(result, rule, undecided),
                "title": title,
                "location": location,
                "evidence": _truncate(" ".join(evidence), MAX_EVIDENCE),
                "references": _references(rule, message),
                "source": {"type": "tool", "name": tool_name, "rule_id": rule_id},
                "status": "open",
                "first_seen": today,
            }
            if tool_version:
                finding["source"]["version"] = str(tool_version)
            control = _mapped(rule_id, control_map, "control")
            if control:
                finding["control"] = control
            remediation = _text(rule.get("help")) or _text(rule.get("fullDescription"))
            if remediation:
                finding["remediation"] = _truncate(remediation, MAX_REMEDIATION)
            line_hash = (result.get("partialFingerprints") or {}).get(LINE_HASH)
            own_hash = isinstance(line_hash, str) and line_hash != ""
            found.append((finding, line_hash if own_hash else sources.code(location), own_hash))
    _set_ids(domain, found)
    return [finding for finding, _, _ in found]


def _rank(finding: Dict[str, Any]) -> Tuple[int, int]:
    return SEVERITY_ORDER.index(finding["severity"]), CONFIDENCE_ORDER.index(finding["confidence"])


def merge(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """De-duplicate by id, keeping the most severe, and sort by severity, then path, then line."""
    unique: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        known = unique.setdefault(finding["id"], finding)
        if _rank(finding) < _rank(known):
            unique[finding["id"]] = finding
    return sorted(
        unique.values(),
        key=lambda f: (
            SEVERITY_ORDER.index(f["severity"]),
            f["location"].get("path", ""),
            f["location"].get("line", 0),
        ),
    )


def document(findings: List[Dict[str, Any]], producer: str) -> Dict[str, Any]:
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    return {
        "schema": SCHEMA,
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "producer": {"name": producer, "version": PRODUCER_VERSION},
        "findings": findings,
    }


def _load_json(path: Path, what: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {what} {path}: {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{what} {path} is not valid JSON: {exc.msg} (line {exc.lineno})") from exc


def _load_control_map(path: Optional[Path]) -> ControlMap:
    if path is None:
        return {}
    data = _load_json(path, "control map")
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, dict):
        raise InputError(f"control map {path} must be an object with a 'rules' object")
    for pattern, entry in rules.items():
        where = f"control map {path}: '{pattern}'"
        fields = {"control": entry} if isinstance(entry, str) else entry
        if not isinstance(fields, dict) or not fields or not set(fields) <= {"control", "severity"}:
            raise InputError(f"{where} must be a control id or an object with 'control', 'severity' or both")
        if "control" in fields and not (isinstance(fields["control"], str) and CONTROL_RE.match(fields["control"])):
            raise InputError(f"{where} maps to invalid control id {fields['control']!r}")
        if "severity" in fields and fields["severity"] not in SEVERITY_ORDER:
            allowed = ", ".join(SEVERITY_ORDER)
            raise InputError(f"{where} sets invalid severity {fields['severity']!r}; use one of {allowed}")
    return rules


def _output_file(output: Path, project: Path) -> Path:
    """Return the file --output names if it is <project>/.sdlc/findings/<name>.json; raise InputError otherwise.

    `project` is an absolute path without symbolic links.
    """
    folder = project / ".sdlc" / "findings"
    for path in (folder.parent, folder, folder / output.name):
        if path.is_symlink():
            raise InputError(f"{path} is a symbolic link; --output writes only to a real file and folder")
    if (
        not output.name.endswith(".json")
        or (project / output).parent.resolve() != folder
        or (folder / output.name).is_dir()
    ):
        raise InputError(f"--output must be .sdlc/findings/<name>.json in the current folder ({project}), got {output}")
    if output.name.casefold() == CORE_FINDINGS_NAME:  # SDLC.json is the same file on macOS
        raise InputError(f"{output} belongs to sdlc-core and never blocks a gate; use the plugin's own name")
    return folder / output.name


def _write(target: Path, text: str) -> None:
    """Write a temporary file next to the target, then rename it, so a link is never followed."""
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.replace(temporary, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise
    except OSError as exc:
        raise InputError(f"cannot write {target}: {exc.strerror or exc}") from exc


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Convert SARIF 2.1.0 to SDLC findings (sdlc-findings/v1).")
    parser.add_argument("reports", nargs="+", type=Path, help="SARIF files")
    parser.add_argument("--domain", required=True, help="finding id prefix, e.g. APPSEC")
    parser.add_argument("--producer", default="sarif-to-findings", help="producer name written to the output")
    parser.add_argument(
        "--control-map",
        type=Path,
        help='JSON: {"rules": {"<glob>": "<CONTROL-ID>" or {"control": "<CONTROL-ID>", "severity": "<SEVERITY>"}}}',
    )
    parser.add_argument("--base-dir", type=Path, default=Path.cwd(), help="make absolute paths relative to this")
    parser.add_argument("--output", type=Path, help="write .sdlc/findings/<name>.json instead of stdout")
    parser.add_argument("--fail-on", choices=SEVERITY_ORDER, help="exit 1 if any finding is at or above this")
    args = parser.parse_args(argv)

    if not DOMAIN_RE.match(args.domain):
        print(f"error: --domain must be upper-case letters/digits, got {args.domain!r}", file=sys.stderr)
        return 2
    try:
        target = _output_file(args.output, Path.cwd().resolve()) if args.output else None
        control_map = _load_control_map(args.control_map)
        collected: List[Dict[str, Any]] = []
        for report in args.reports:
            collected.extend(convert(_load_json(report, "SARIF report"), args.domain, control_map, args.base_dir))
        findings = merge(collected)
        text = json.dumps(document(findings, args.producer), indent=2, ensure_ascii=False) + "\n"
        if target:
            _write(target, text)
        else:
            sys.stdout.write(text)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.fail_on:
        threshold = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f["severity"]) <= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
