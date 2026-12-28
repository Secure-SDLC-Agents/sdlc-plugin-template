# Changelog

All notable changes to this plugin are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Plugin skeleton: read-only reviewer agent, domain checklist skill, `/example:review` command.
- `bin/example-findings`: converts SARIF 2.1.0 output to `sdlc-findings/v1` without copying code snippets.
- Vendored `findings.schema.json` from sdlc-hub.
- CI: manifest validation, script tests, secret scan, workflow lint and audit.
- `engines.claude-code` in `plugin.json`: Claude Code 2.1.334 or later.
- "Running helpers" note in the reviewer agent and the `review` skill: one helper per command, with the full path as fallback.
- Checklist steps: compare public plugins before the spec, add `test_evals.py`, keep `engines` at the oldest tested version.
- Converter: a control map entry can also set the severity of a rule: `{"control": "<ID>", "severity": "<severity>"}`. Existing maps keep working.
- Converter: severity and confidence of Anthropic's `claude-security` plugin are read from its property bag.
- Converter: the confidence of zizmor's findings is read from its results. Before, all of them were `medium`.
- `test_components.py`: checks that each agent's instructions match its tools and skills.

### Changed
- `/example:review` is now a skill, `skills/review/SKILL.md`, instead of `commands/review.md`. Its name is the same.
  - Only the user can start it (`disable-model-invocation: true`), because it writes files.
  - It pre-approves reading tools and `example-findings` only. `Write` and other `Bash` commands now ask for permission.
  - It never overwrites an earlier report.
- `example-checklist` is hidden from the `/` menu (`user-invocable: false`), because it is knowledge and not a command.
- Evals are documented as local runs only, never in CI.
- `example-findings --output` writes only `.sdlc/findings/<name>.json` in the current folder. It refuses every other path, also when `..` or a symbolic link leads there, and also the name `sdlc.json`, which belongs to `sdlc-core` and never blocks a gate. It replaces the file atomically.
- Duplicate findings: the most severe one is kept, not the first one.
- `example-reviewer` writes no files. It returns its findings and `/example:review` saves them.
- Converter: a finding's id contains the flagged code instead of its line number (sdlc-hub decision D23). An exception still matches when the code above it moves, and no longer matches when the flagged code changes. This changes every id once.

### Fixed
- Converter: a suppressed SARIF result is no longer dropped. Before, a `nosemgrep` comment in a pull request removed the finding, although only `.sdlc/exceptions.yaml` may accept a risk.
- Converter: the confidence of Semgrep's findings comes from the rule's confidence tag. Before, all of them were `high`.
- Converter: SARIF results with `kind` `pass`, `notApplicable` or `informational` are no longer findings. `open` and `review` stay findings with low confidence.
- Converter: a `claude-security` finding that is older than the scanned change keeps its real severity instead of `low`, and its evidence says that it is older.
- Converter: Semgrep CE findings use the result's message as title instead of "Semgrep Finding: <rule id>". This changes their ids once, because the title is part of the fingerprint.
- `example-reviewer` loads the `example-checklist` skill through `skills`; its tools could not load it before.
