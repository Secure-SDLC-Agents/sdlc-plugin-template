## What and why

<!-- One or two sentences. Link the spec or issue. -->

## Checks

- [ ] `claude plugin validate --strict .` passes
- [ ] `python3 -m unittest discover -s scripts/tests` passes (if scripts changed)
- [ ] Evals run locally, never in CI, and meet thresholds; results are in this PR (if agents or skills changed)
- [ ] The spec says which public plugins were considered, and why each was used, wrapped or skipped (if this PR adds a capability)
- [ ] `CHANGELOG.md` and `version` in `.claude-plugin/plugin.json` updated (if this is releasable)
- [ ] No secrets, private app names, account IDs, hostnames or IPs added
- [ ] Control IDs in `docs/CONTROLS.md` match the `sdlc-core` catalog
