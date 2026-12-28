# sdlc-plugin-template

GitHub template repository for **SDLC Agents** plugins. Every agent repository (`sdlc-appsec`, `sdlc-iac`, …) starts from it, so all agents share one layout, one set of contracts and one CI.

> Creating a new agent? Click **Use this template** (or `gh repo create Secure-SDLC-Agents/sdlc-<domain> --template Secure-SDLC-Agents/sdlc-plugin-template --public`), then follow [TEMPLATE-CHECKLIST.md](TEMPLATE-CHECKLIST.md).

## Layout

```text
.claude-plugin/plugin.json      manifest: name, version, description, license, keywords, engines
agents/example-reviewer.md      read-only reviewer subagent (pattern for every reviewer)
skills/example-checklist/       domain checklist + references/ loaded on demand
skills/review/                  slash command /example:review
bin/example-findings            SARIF → findings converter, on PATH while the plugin is enabled
scripts/                        Python 3.9+ standard-library helpers and their unittest suite
schemas/                        vendored contracts from sdlc-hub + SOURCE (hub commit)
evals/<case>/                   prompt.md + graders/*.md, run locally with `claude plugin eval`
docs/CONTROLS.md                control IDs this plugin owns
```

The rules behind this layout are in the hub's [agent design standard](https://github.com/Secure-SDLC-Agents/sdlc-hub/blob/main/docs/standards/agent-design-standard.md).

## Install

Needs Claude Code 2.1.334 or later (`engines` in `plugin.json`) and Python 3.9 or later for the helpers.

Plugins are installed from the `sdlc-hub` marketplace, which pins each plugin to a release tag and commit SHA:

```text
/plugin install example --marketplace Secure-SDLC-Agents/sdlc-hub
```

To link an application, add the hub to the app's `.claude/settings.json` (`extraKnownMarketplaces` + `enabledPlugins`) and install with `--scope project`; the hub's README has the full steps.

## Develop and test locally

```bash
claude plugin validate --strict .                  # manifest, agents, skills
python3 -m unittest discover -s scripts/tests -v   # helper scripts
claude --plugin-dir .                              # try the plugin in a session without installing it
```

Claude Code 2.1.336 to 2.1.345 fail `--strict` on every plugin that has a `bin/` folder. Use another version to validate.

**Evals run on your machine, never in CI** (decision D17 in the hub). They call a model and count toward your Claude plan, so CI has no API key and runs only free checks. Run them before a release, 3 runs per case (the default), and put the results in the pull request:

```bash
claude plugin eval . --ablation none --no-publish --max-cost-usd 2
```

- `--ablation none` skips the comparison run without the plugin.
- `--no-publish` keeps the report on your machine; `evals/results/` is git-ignored.
- While tuning, run one case once: add `--case <name> --runs 1`.
- An eval run cannot ask for permission. When a case runs a helper, grant it by name and by full path: `--allow-tools "Bash(example-findings *)" "Bash($PWD/bin/example-findings *)"`.

## Findings converter

`bin/example-findings` turns SARIF 2.1.0 reports into one `sdlc-findings/v1` document. Python 3.9 or later, standard library only.

```bash
example-findings --domain APPSEC --producer example --control-map map.json \
  --output .sdlc/findings/example.json semgrep.sarif
```

**Which results become findings.** SARIF gives each result a `kind`; the default is `fail`.

| `kind` | Result |
|---|---|
| `fail`, missing or unknown | A finding |
| `pass`, `notApplicable`, `informational` | Skipped: the tool says there is no problem |
| `open`, `review` | A finding with `confidence: low`. The tool could not decide, and "not decided" is not "passed", so a person checks it. The evidence says so |

A suppressed result, for example one with a `nosemgrep` comment, stays a finding, and its evidence says that it was suppressed. Only `.sdlc/exceptions.yaml` accepts a risk, because an exception has an owner and an end date.

An `open` or `review` finding can still block a gate, like any other finding of its severity. Fix it, or accept the risk with an owner and an end date.

**Severity.** The first of these that has a value wins:

1. the control map;
2. `properties.claudeSecurityPlugin.severity`, from Anthropic's `claude-security` plugin. Unknown values are ignored;
3. `security-severity`, a CVSS-style score;
4. the SARIF `level` of the result, then of the rule.

A `claude-security` finding that is older than the scanned change keeps its real severity and stays `open`. Its evidence says that it is older, and the gate treats it like any other finding. Without a known severity it becomes `medium` (or the rule's default level), because its `level: note` states its age and not its severity.

**Confidence.** The first of these that has a value wins:

1. `low` for `open` and `review` results;
2. `properties.claudeSecurityPlugin.confidence`;
3. `properties["zizmor/confidence"]`, from zizmor;
4. the rule's tag `LOW CONFIDENCE`, `MEDIUM CONFIDENCE` or `HIGH CONFIDENCE`, from Semgrep, which gives every rule the precision `very-high`;
5. the rule's `precision`, a CodeQL convention;
6. `medium`.

At assurance level `high` a medium finding blocks a gate only when its confidence is `high`, so this value matters.

**Control map.** Each entry maps a rule id glob to a control ID, or to an object with `control`, `severity` or both:

```json
{
  "rules": {
    "*.md5-used-as-password": { "control": "APPSEC-001", "severity": "critical" },
    "generic.secrets.*": { "severity": "high" },
    "javascript.*": "APPSEC-002"
  }
}
```

- The first matching entry that sets a value wins, separately for control and severity. Put specific globs first.
- When the map changes a severity, the evidence names both values.
- Use it to correct a scanner's rating for every app. Do not lower a severity to get one app through a gate: that needs an entry in `.sdlc/exceptions.yaml`, with an owner and an end date.

**Output.** `--output` writes only `.sdlc/findings/<name>.json` in the current folder, so run it from the project root. It refuses every other path, also when `..` or a symbolic link leads there. It also refuses the name `sdlc.json` in any case: that file belongs to `sdlc-core`, and `sdlc-gate` never lets its findings block. Use the plugin's own name. Without `--output` the document goes to standard output.

**Exit codes.** 0: converted. 1: a finding is at or above `--fail-on`. 2: usage, input or output error.

## Release

1. Merge the change through a PR, with Conventional Commit messages and an updated `CHANGELOG.md` and `version` in `plugin.json`.
2. Tag the merged commit: `claude plugin tag --push` (creates `<plugin>--v<version>`).
3. Open a PR in `sdlc-hub` that moves this plugin's marketplace entry to the new tag and commit SHA.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
