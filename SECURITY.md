# Security Policy

## System and Scope

Threat Intel Feed is a public static dashboard backed by scheduled GitHub Actions workflows. The collector retrieves CISA, NVD, URLhaus, and ThreatFox data, normalizes it into `data/intelligence.json`, and may commit updates to the repository. GitHub Pages publicly serves the dashboard and generated data.

This policy covers the collector, generated-data handling, frontend rendering, and repository workflows, including their credentials and GitHub permissions.

## Threat Model and Trust Boundaries

Provider responses and their feed titles, summaries, IOC values, timestamps, and links are untrusted input. The collector processes this data in GitHub Actions, where workflows may receive API credentials and repository permissions. A provider or response path may be compromised; crafted provider data remains in scope when it could affect workflow credentials, repository contents, or deployment permissions.

The browser displays generated data to public site visitors. Provider content must not execute as code, and IOC destinations must not be visited automatically. Repository contributors and workflow operators can change code and workflow configuration; workflow jobs should receive only the permissions they need.

## Security Invariants

- External feed data must not execute as code or active HTML in the browser.
- External links must be restricted to safe HTTP or HTTPS destinations; IOC URLs must not be fetched automatically.
- Collection requests must use fixed provider endpoints and must not let feed data redirect requests to arbitrary destinations.
- Provider failures must not silently replace retained data with incomplete or invalid output.
- Secrets must not be written to generated data, frontend assets, logs, or commits.
- Workflow permissions must be limited to the operations each job requires.
- External input size and processing cost should be bounded where practical.

## Reportable Findings and Severity Context

Report a security issue when an attacker has a realistic path to a broken control and can gain an unauthorized capability or cause meaningful impact. This includes crafted data from a compromised provider or response path when it can affect workflow secrets, repository contents, or deployment permissions. Other examples include script execution through feed content, disclosure of workflow credentials, unauthorized repository or deployment changes, server-side requests to attacker-selected destinations, or denial of service that materially affects a trusted workflow.

Assess the attacker’s actual access, required provider or contributor compromise, affected workflow permissions, and concrete impact when rating severity. Provider compromise is a relevant prerequisite, not by itself a vulnerability. A provider outage or inaccurate feed entry alone is not a security finding. A weakness that only causes a recoverable collector failure is generally a hardening concern unless it creates meaningful security impact.

## Out of Scope, Exclusions, and Accepted Risk

No security finding classes are excluded by default. Do not treat an unverified mitigation or deployment assumption as accepted risk.

Routine provider outages, inaccurate intelligence, and the presence of malicious IOC values are not vulnerabilities by themselves. Report them only when they expose a separate security control failure.

## Known Limitations and Compensating Controls

The dashboard is public and static, and the collector uses fixed provider URLs. The frontend renders feed values through DOM APIs and sanitizes advisory markup. The collector currently reads provider responses without an explicit byte limit. Reviews should verify these controls and account for this limitation when assessing provider-controlled input.
