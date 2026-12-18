"""Human-readable terminal formatters for Obveri CLI output."""

from __future__ import annotations

from typing import Any


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[: width - 1] + "…"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    header_line = "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))
    divider = "  ".join("-" * widths[i] for i in range(len(headers)))
    lines = [header_line, divider]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def format_doctor(report: dict[str, Any]) -> str:
    status = "OK" if report.get("ok") else "BLOCKED"
    checks = report.get("checks", [])
    version = report.get("version")
    platform = report.get("platform")
    for check in checks:
        evidence = check.get("evidence") or {}
        if version is None and check.get("name") == "package":
            version = evidence.get("version")
        if platform is None and check.get("name") == "platform":
            platform = evidence.get("platform")
    meta = " · ".join(part for part in (f"v{version}" if version else "", str(platform or "")) if part)
    header = f"Obveri Doctor: {status}" + (f" ({meta})" if meta else "")
    lines = [header, ""]
    rows = []
    for check in checks:
        rows.append(
            [
                str(check.get("status", "")),
                str(check.get("name", "")),
                str(check.get("detail", "")),
            ]
        )
    if rows:
        lines.append(_table(["STATUS", "CHECK", "DETAIL"], rows))
    return "\n".join(lines)


def format_init(payload: dict[str, Any]) -> str:
    state = "INITIALIZED" if payload.get("created") else "VERIFIED"
    path = payload.get("registry_path", "")
    lines = [
        f"Obveri Registry: {state}",
        f"  Path:    {path}",
        f"  Leases:  {payload.get('lease_count', 0)}",
        f"  Tip:     set OBVERI_REGISTRY={path} to omit --registry on CLI commands",
    ]
    return "\n".join(lines)


def format_list(payload: dict[str, Any]) -> str:
    summary = payload.get("summary", {})
    leases = payload.get("leases", [])
    lines = [
        f"Obveri Leases: {summary.get('total', len(leases))} total · {summary.get('blocking', 0)} blocking",
    ]
    if not leases:
        lines.append("  (no leases recorded)")
        return "\n".join(lines)

    rows = []
    for lease in leases:
        ports = ",".join(str(p) for p in lease.get("declared_ports") or []) or "-"
        candidate = str(lease.get("candidate_digest") or "")[:12] or "-"
        rows.append(
            [
                _truncate(str(lease.get("lease_id", "")), 24),
                str(lease.get("state", "")),
                ports,
                candidate,
                _truncate(str(lease.get("worktree_path") or lease.get("project_path") or ""), 40),
            ]
        )
    lines.append("")
    lines.append(_table(["LEASE ID", "STATE", "PORTS", "CANDIDATE", "WORKTREE"], rows))
    return "\n".join(lines)


def format_inspect(payload: dict[str, Any]) -> str:
    lease = payload.get("lease", {})
    observations = payload.get("observations", [])
    audit = payload.get("audit", [])
    ports = ",".join(str(p) for p in lease.get("declared_ports") or []) or "-"
    lines = [
        f"Lease: {lease.get('lease_id', '')} [{lease.get('state', '')}]",
        f"  Project:    {lease.get('project_path', '')}",
        f"  Worktree:   {lease.get('worktree_path', '')}",
        f"  Candidate:  {lease.get('candidate_digest', '')}",
        f"  Owner:      {lease.get('owner_actor_id', '')} ({lease.get('owner_session_id', '')})",
        f"  Ports:      {ports}",
        f"  Generation: {lease.get('fence_generation', '')}",
        f"  Updated:    {lease.get('updated_at', '')}",
        f"  Evidence:   {len(observations)} observation(s) · {len(audit)} audit event(s)",
    ]
    if audit:
        lines.append("")
        rows = [
            [
                str(ev.get("seq", "")),
                str(ev.get("event_type", "")),
                str(ev.get("created_at", "")),
            ]
            for ev in audit[-10:]
        ]
        lines.append(_table(["SEQ", "EVENT", "AT"], rows))
    return "\n".join(lines)


def format_preflight(result: dict[str, Any]) -> str:
    decision = "ALLOW" if result.get("allowed") else "BLOCK"
    scope = result.get("scope", {})
    ports = ",".join(str(p) for p in scope.get("ports") or []) or "-"
    lines = [
        f"Obveri Preflight: {decision}",
        f"  Project:   {scope.get('project_path', '')}",
        f"  Worktree:  {scope.get('worktree_path') or '-'}",
        f"  Candidate: {str(scope.get('candidate_digest') or '')[:16]}…",
        f"  Ports:     {ports}",
        f"  Policy:    {result.get('policy', '')}",
    ]
    blockers = result.get("blockers", [])
    if blockers:
        lines.append("")
        rows = [
            [
                str(item.get("code", "")),
                str(item.get("lease_id") or item.get("port") or "-"),
                str(item.get("message") or item.get("reason") or ""),
            ]
            for item in blockers
        ]
        lines.append(_table(["BLOCKER", "SCOPE", "DETAIL"], rows))
    return "\n".join(lines)
