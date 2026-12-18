# Security Policy

Obveri is a pre-release local resource registry and Windows trusted-user runtime alpha. Treat every security claim as bounded by the current documentation and known limitations.

## Supported versions

| Version | Security support |
|---|---|
| `0.2.0a2` | Candidate under active review; fixes are developed on the current reviewed candidate. |
| Earlier versions and unreleased branches | Not supported. |

No public package or production service is currently supported. Obveri must receive no production credentials or production secrets. The trusted-user alpha does not isolate mutually hostile processes that share one authorized Windows account.

## Report a vulnerability privately

Do not open a public issue, discussion, pull request, or social-media post for a suspected vulnerability.

Before the repository is made public, the release owner must enable GitHub Private Vulnerability Reporting and verify this private report URL with a non-owner account:

https://github.com/obveri/obveri/security/advisories/new

Until that private channel has been verified, public-source launch is blocked. If the link does not offer a private report form, retain the report locally and do not disclose exploit details in a public channel.

A useful report includes:

- affected Obveri version, commit, and candidate digest;
- operating system, Python version, and installation method;
- the smallest safe reproduction that does not contain credentials or personal data;
- expected and observed behavior;
- impact, required privileges, and whether the issue crosses an OS-user boundary;
- any suggested mitigation.

Never attach real tokens, broker keys, ownership tokens, DPAPI material, customer data, private paths, database files, or production logs. Use synthetic fixtures and redact identifiers.

## Scope

Security-sensitive surfaces include the Python package and CLIs, SQLite registry and audit chain, candidate hashing, Windows broker and Job Object lifecycle, Named Pipe transport and authorization, ownership credentials and receipts, the Team Skill installer, release artifacts, schemas, examples, and the public website source.

The following documented limitations are not by themselves vulnerabilities:

- no hostile-same-Windows-user isolation;
- no production/deployment authority boundary;
- no managed macOS or Linux lifecycle runtime;
- no authenticated ownership-token adoption or recovery;
- caller-supplied actor, session, risk, and candidate metadata;
- separate registry databases do not coordinate admission.

A bypass, unsafe fallback, secret disclosure, unauthorized mutation, path-boundary failure, candidate/evidence substitution, cleanup false-positive, or contradiction of those documented limits is in scope.

## Handling expectations

Maintainers will acknowledge valid private reports on a best-effort basis. Obveri currently has no paid support contract or guaranteed response-time SLA. Disclosure timing must be coordinated through the private advisory and must not precede a reviewed fix or explicit maintainer decision.

Security fixes require a regression test, a frozen candidate digest, full applicable verification, and independent review. Publishing an advisory, release, package, tag, or repository visibility change remains a separate human approval gate.
