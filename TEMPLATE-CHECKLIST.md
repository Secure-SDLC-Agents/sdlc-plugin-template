# New agent checklist

Work through this list in a new repository created from the template, then delete this file in the same PR.

## Before you start
- [ ] Public plugins and tools that already do this job were compared first (hub plan §5.3, decision D16). The spec's table "Public plugins considered" says for each one: use, wrap or skip, and why. This repository builds only the missing part.
- [ ] Third-party plugins are installed and pinned to a reviewed commit SHA, never copied into this repository (decision D18).
- [ ] The agent's spec is approved in `sdlc-hub/docs/specs/<domain>.md`.
- [ ] The plugin name is final (renaming later breaks every app's `enabledPlugins` key).

## Rename
- [ ] `.claude-plugin/plugin.json`: `name`, `displayName`, `description`, `homepage`, `repository` (point to the new repository), `keywords`.
- [ ] `agents/example-reviewer.md` → `agents/<role>.md`; update `name`, `description`, `tools`, `model`, and `skills` (the checklist skill it loads, under its new name).
- [ ] `skills/example-checklist/` → `skills/<topic>/`; update `name` and `description`.
- [ ] `skills/review/SKILL.md`: adjust or replace. A slash command is a skill named after its verb, invoked as `/<plugin>:<name>`; keep the folder and `name` the same. Keep `disable-model-invocation: true` if it writes files or records an approval.
- [ ] `bin/example-findings` → `bin/<plugin>-findings`; update every reference in agents and skills, including `allowed-tools` and the example in the "Running helpers" note.
- [ ] `.sdlc/findings/example.json` and `docs/sdlc/reports/example/` paths → the plugin name.
- [ ] `.github/CODEOWNERS`: real owners.
- [ ] `README.md`: title, purpose, commands, examples.

## Fill in
- [ ] Replace the example controls in `skills/*/SKILL.md`, `skills/*/references/controls.md` and `docs/CONTROLS.md` with the spec's control IDs.
- [ ] Write the control map for the domain's scanners: rule ids to control IDs, and a severity where the scanner's rating is wrong for us (README, "Findings converter").
- [ ] Add the domain's scanner wrappers under `scripts/` with unit tests, exposed through `bin/`.
- [ ] Every skill and subagent that names a `bin/` helper carries the "Running helpers" note (agent design standard §1).
- [ ] Replace `evals/example-review/` with the five required cases (agent design standard §9).
- [ ] Add `scripts/tests/test_evals.py`, which checks the case and grader files and runs each fixture against the helpers, without a model. This is the only eval check in CI.
- [ ] Vendor any further schemas the plugin uses and update `schemas/SOURCE`.

## Verify
- [ ] `engines.claude-code` in `plugin.json` is the oldest Claude Code version this plugin was tested with. It starts at the version CI pins (`CLAUDE_CODE_VERSION` in `.github/workflows/ci.yml`); raise it when the plugin needs a newer feature, and the CI pin with it.
- [ ] `claude plugin validate --strict .`
- [ ] `python3 -m unittest discover -s scripts/tests -v`
- [ ] `claude plugin eval . --ablation none --no-publish --max-cost-usd <limit>` meets the spec's thresholds in a local run, 3 runs per case; the results are in the PR. Never add it, or an API key, to CI (decision D17).
- [ ] Repository ruleset applied: PR required, required checks, no force push.
- [ ] Delete `TEMPLATE-CHECKLIST.md`.
