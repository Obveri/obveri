# Obveri

**Observe. Verify. Proceed.** · <https://obveri.com>

The distribution and Python package are `obveri`; the only commands are `obveri` and `obveri-broker`.

Obveri is building a provider-neutral proof and policy plane for consequential agent work.

This `0.2.0a2` trusted-user alpha contains the Phase 1A fenced registry plus a Windows Golden Path broker prototype: native Named Pipe IPC with a protected current-user/System DACL, remote rejection, pipe-bound client-token and server process-token SID checks, HMAC-SHA256 mutual authentication, a server-side credential capability gate and bounded I/O; durable idempotency; atomic admission among brokers sharing one registry database; suspended creation-time Job Object membership on Windows 10/Server 2016 and later; closeout verified against empty-Job accounting plus root PID/ports; and candidate-bound cleanup receipts with per-observation timestamps. Separate registry databases do not coordinate admission. Obveri is intended to support Windows, macOS and Linux, but the managed lifecycle is currently supported only by the Windows alpha; macOS and Linux require native broker implementations and on-device verification. The alpha does not provide hostile-same-user separation, independently issued per-agent credentials, TTL/adoption, artifact/test attestation, a general policy engine, or production/deployment enforcement.

The comprehensive product, architecture, operational, security, and verification documentation is in `README.md` and `docs/` inside the source distribution. The [planned public source destination](https://github.com/obveri/obveri) may remain unavailable until the separate release-authorization gate opens it; neither a prepared destination nor source availability means that package publication, deployment, invitations, or production support have been activated.

Public project policies:

- [Security and private vulnerability reporting](https://github.com/obveri/obveri/security/policy)
- [Support boundary](https://github.com/obveri/obveri/blob/main/SUPPORT.md)
- [Privacy and data handling](https://github.com/obveri/obveri/blob/main/docs/PRIVACY_AND_DATA_HANDLING.md)

## Minimal Windows broker workflow

For the supported one-command dogfood path, run a direct `.exe` from a Git worktree (the literal `--` is mandatory):

```bash
obveri run --port 8080 -- python.exe -m http.server 8080
```

The wrapper derives the candidate, owns a short-lived attached-I/O broker, writes an authoritative PID locator plus JSONL, monitors unchanged liveness through read-only adaptive probes that do not enter the durable request journal, persists status evidence when a probe finds terminal or anomalous state, records `LOST` rather than continuing to claim live Job ownership when restart recovery finds that containment authority is gone, reconciles ambiguous requests with fresh logical IDs, verifies closeout and bounded broker shutdown, then returns the raw child DWORD. Ctrl+C returns `130` only after cleanup. Uncertain cleanup returns `2`; shell scripts, arbitrary environment injection and non-Windows lifecycle are unsupported. The explicit surface includes `--registry`, `--runtime-root`, `--result-jsonl`, repeatable `--port`, `--cleanup-observe-seconds`, `--actor`, `--session`, `--client-id`, `--template-id`, `--workload-category` and `--concurrency-scenario`; it is bounded orchestration, not a direct general broker-mutation command. It has no campaign option; v7 campaign operators must follow the runbook's process-scoped `LOCALAPPDATA` setup and keep registry/runtime/result evidence outside the locator-only campaign directory.

The source distribution includes `docs/DOGFOOD_RUNBOOK.md` with the frozen v7 T01–T12/50-run protocol and `scripts/evaluate_run_dogfood.py`, a strict read-only evidence evaluator that does not execute workloads.

Start one broker per state directory:

```bash
obveri-broker serve --registry C:/work/obveri/resources.db --state-dir C:/work/obveri/broker
```

In another terminal, save a strict `start.json` payload (replace every example value):

```json
{"lease_id":"lease-preview-001","project_path":"C:/work/app","worktree_path":"C:/work/app","owner_actor_id":"agent:local","owner_session_id":"session:001","candidate_digest":"0000000000000000000000000000000000000000000000000000000000000000","argv":["C:/Python311/python.exe","-m","http.server","8080"],"cwd":"C:/work/app","declared_ports":[8080],"risk_class":"low"}
```

```bash
obveri-broker call --state-dir C:/work/obveri/broker --request-id req-start-001 --action start --payload-json @start.json
obveri-broker call --state-dir C:/work/obveri/broker --request-id req-status-001 --action status --payload-json '{"lease_id":"lease-preview-001"}'
obveri-broker call --state-dir C:/work/obveri/broker --request-id req-close-001 --action closeout --payload-json '{"lease_id":"lease-preview-001","candidate_digest":"0000000000000000000000000000000000000000000000000000000000000000"}'
```

Receipts are written under `<state-dir>/receipts/`. Stop the server with Ctrl+C. Reuse a request ID only for an exact network retry of the same payload. After a journaled `CLEANUP_BLOCKED`, resolve the observer/port issue and retry closeout with a new request ID; never blindly replay a `REQUEST_INDETERMINATE` start.
