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

### Changed
- `/example:review` is now a skill, `skills/review/SKILL.md`, instead of `commands/review.md`. Its name is the same.
  - Only the user can start it (`disable-model-invocation: true`), because it writes files.
  - It pre-approves reading tools and `example-findings` only. `Write` and other `Bash` commands now ask for permission.
  - It never overwrites an earlier report.
- `example-checklist` is hidden from the `/` menu (`user-invocable: false`), because it is knowledge and not a command.
- Evals are documented as local runs only, never in CI.
