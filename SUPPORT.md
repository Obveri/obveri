# Support

Obveri is pre-release software. Community support is provided on a best-effort basis with no guaranteed response time, resolution time, uptime, or compatibility SLA.

## Where to ask

- Usage question or reproducible bug: open the appropriate GitHub issue template.
- Feature or design proposal: use the feature-request template and state the outcome, non-goals, and safety impact.
- Suspected vulnerability: follow `SECURITY.md`; never disclose exploit details in a public issue.

Before opening an issue, search existing issues and documentation. Include the Obveri version and commit, candidate digest when relevant, operating system, Python version, installation method, synthetic reproduction, expected/observed behavior, and redacted logs.

## Support boundary

The current supported release lane is a Windows trusted-user alpha. macOS and Linux registry/observation behavior may have automated evidence, but their managed lifecycle runtime is not supported. Obveri is not production authority and must receive no production credentials, deployment permission, or customer data.

Maintainers may close reports that cannot be reproduced, fall outside the documented scope, request unsafe behavior, expose sensitive data, or concern an unsupported environment. Security, data-loss, authority-bypass, and cleanup false-positive reports receive priority, but remain best-effort until a formal support program is announced.

## Data and diagnostics

Obveri has no telemetry or automatic evidence upload. Reporters decide what to share and must redact secrets, tokens, private paths, usernames, hostnames, customer data, database contents, and personal information. See `docs/PRIVACY_AND_DATA_HANDLING.md`.
