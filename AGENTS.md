<!-- Repository-specific guidance for agents working on Threat Intel Feed. -->
# Agent Guidance

These instructions apply to this repository. Follow higher-level user and workspace instructions as well; this file adds project-specific context and does not override them.
If a deeper directory adds its own `AGENTS.md`, follow that guidance for files under that directory too.

## Project Scope

Threat Intel Feed is a public static dashboard. `collector.py` fetches and normalizes provider data, `data/intelligence.json` stores the generated snapshot, `app.js` and `activity-chart.js` render it, and GitHub Actions validate, collect, and deploy the site. `SECURITY.md` defines the security boundary and reportability policy; keep changes consistent with it.

## GitHub Work Tracking

- Before starting a new piece of project work, create a GitHub issue with a clear summary, scope, and testable acceptance criteria. If continuing an existing issue, add acceptance criteria when they are missing.
- Move the issue through the Threat Intel Project workflow as work progresses: **In progress** while being worked on, **In review** when a PR is open, and **Done** after the work is merged or otherwise completed.
- Link relevant commit hashes and PR URLs from the issue as they become available.
- Apply the `AGENT` label to issues and PRs created by an AI agent. GitHub comments cannot carry labels, so begin AI-authored issue or PR comments with `[AGENT]`.
- Keep issue status and comments factual; do not mark work done while required validation or review is outstanding.

## Implementation and Data Handling

- Inspect the current code and preserve unrelated user changes. Keep edits focused and follow the existing lightweight, dependency-free architecture.
- Treat all provider responses and feed fields as untrusted. Render text with safe DOM APIs, sanitize advisory markup, allow only safe HTTP(S) links, and never fetch or visit IOC destinations.
- Keep provider requests on the configured fixed endpoints. Do not expose API secrets in generated data, frontend files, logs, tests, or commits.
- Preserve last-known-good source records when collection fails. Do not refresh or rewrite `data/intelligence.json` as incidental test or implementation output; update the snapshot only when the task requires it.
- Keep GitHub Actions pinned to full commit SHAs and scope permissions to the job that needs them. Preserve the version comment beside each pinned action.

## Tests and Documentation

- Add focused tests for non-trivial behavior and edge cases. Use the existing Python `unittest` suite and Node’s built-in test runner for JavaScript tests; avoid adding dependencies without a project need.
- Run relevant checks when practical: Python tests and compilation, JavaScript syntax and tests, workflow validation, and `git diff --check`. State clearly when a check cannot run in the current environment.
- Update `README.md` when setup, data behavior, or user-visible features change. Keep this file focused on agent workflow and repository conventions.
- In the handoff, summarize the change and validation, then provide the issue, commit, and PR links when applicable.
