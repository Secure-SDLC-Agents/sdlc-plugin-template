---
name: review
description: Review the example domain of this app and write a findings report
argument-hint: "[path | git range]  (default: changes since the default branch)"
allowed-tools: Read, Glob, Grep, Bash(example-findings *)
disable-model-invocation: true
---

# /example:review

Review the example domain for: $ARGUMENTS

**Running helpers.** Run each helper as a command of its own, with nothing chained before or after it: no `;`, `&&`, `||` or `|`, and no `echo $?`. Every part of a chained command needs its own permission, and the tool result already shows a non-zero exit code. If a helper answers `command not found`, the plugin's `bin/` folder is not on `PATH` (as in `claude plugin eval` runs). Then run the same command through the helper's full path, which is always `${CLAUDE_PLUGIN_ROOT}/bin/<helper>`, for example `${CLAUDE_PLUGIN_ROOT}/bin/example-findings --domain APPSEC --producer example report.sarif`, and use that form for every later helper call. Never run a helper from another folder, such as a `bin/` inside the project. Quote the path if it contains a space or another character the shell treats specially. A helper's own exit codes are results: handle them as described here. Only if the full path also answers `command not found` or `No such file or directory`, report that and stop. Never search for a helper or run another program in its place.

## Steps

1. Check that `.sdlc/profile.yaml` exists. If not, stop and tell the user to run `/sdlc:init` first.
2. Delegate the review to the `example-reviewer` agent with the scope above. It converts scanner output with `example-findings`, writes no files and returns one findings document. Exit code 2 from that helper is a usage or input error: list it as a gap in the report.
3. Save that document unchanged to `.sdlc/findings/example.json` (this folder is git-ignored).
4. Write a short report to `docs/sdlc/reports/example/<YYYY-MM-DD>-review.md`. If that file already exists, add `-2`, `-3` and so on; never overwrite a report. If the profile says `repository.visibility: public`, the report contains only counts per severity and control status.
5. Show the user the summary table and the next recommended step. Do not fix anything unless the user asks.

## Rules

- Writes only `.sdlc/findings/example.json` and the new report. Change no other file.
- Never commit, push, merge, or change GitHub or cloud settings.
