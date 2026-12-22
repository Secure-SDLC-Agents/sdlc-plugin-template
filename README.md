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

## Release

1. Merge the change through a PR, with Conventional Commit messages and an updated `CHANGELOG.md` and `version` in `plugin.json`.
2. Tag the merged commit: `claude plugin tag --push` (creates `<plugin>--v<version>`).
3. Open a PR in `sdlc-hub` that moves this plugin's marketplace entry to the new tag and commit SHA.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
