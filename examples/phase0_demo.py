#!/usr/bin/env python3
"""Executable Obveri Phase 0 vertical-slice demonstration."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
from pathlib import Path

from obveri.observer import LocalProcessObserver
from obveri.preflight import preflight_scope
from obveri.reconcile import reconcile_lease
from obveri.registry import Registry, utc_now


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", required=True)
    arguments = parser.parse_args()
    directory = Path(arguments.directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    database = directory / "resources.db"

    observer = LocalProcessObserver()
    identity = observer.observe(os.getpid())
    if identity is None:
        raise RuntimeError("current process could not be observed")
    timestamp = utc_now()
    candidate_a = digest("phase-0-candidate-a")
    lease = {
        "schema_version": 1,
        "lease_id": "demo-current-process",
        "state": "REQUESTED",
        "project_path": str(directory),
        "worktree_path": str(directory),
        "owner_actor_id": "demo",
        "owner_session_id": "demo-session",
        "candidate_digest": candidate_a,
        "resource_type": "demo_process",
        "adapter": "local-observer-v1",
        "assurance_level": "snapshot_only",
        "command_digest": digest("phase0_demo.py"),
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [],
        "resource_identity": identity,
        "fence_generation": 1,
        "created_at": timestamp,
        "updated_at": timestamp,
        "expires_at": None,
    }

    ownership_token = secrets.token_bytes(32)
    with Registry.open(database) as registry:
        registry.register_lease(lease, ownership_token=ownership_token)
        for state in ("PREPARING", "STARTING", "ACTIVE"):
            registry.transition(
                "demo-current-process",
                state,
                reason="Phase 1A demo progression",
                expected_generation=1,
                ownership_token=ownership_token,
            )
        reconciled = reconcile_lease(
            registry,
            "demo-current-process",
            observer,
            expected_generation=1,
            ownership_token=ownership_token,
        )
        conflicting = preflight_scope(
            registry,
            project_path=str(directory),
            worktree_path=str(directory),
            candidate_digest=digest("phase-0-candidate-b"),
            ports=[],
        )
        clear_directory = directory / "unrelated-project"
        clear = preflight_scope(
            registry,
            project_path=str(clear_directory),
            worktree_path=str(clear_directory),
            candidate_digest=digest("unrelated-candidate"),
            ports=[],
        )
        registry.verify_audit_chain()
        result = {
            "registry": str(database),
            "registered_state": registry.get_lease("demo-current-process")["state"],
            "reconcile": {
                "classification": reconciled["classification"],
                "state": reconciled["state"],
            },
            "conflicting_preflight_allowed": conflicting["allowed"],
            "conflicting_blockers": [item["code"] for item in conflicting["blockers"]],
            "clear_preflight_allowed": clear["allowed"],
            "automatic_kill_capability": hasattr(observer, "kill"),
            "audit_chain": "verified",
        }
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
