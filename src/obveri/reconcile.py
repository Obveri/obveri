"""Read-only reconciliation of durable leases against live OS observations."""

from __future__ import annotations

from typing import Any, Protocol

from .observer import ObservationUnavailable
from .registry import Registry


class Observer(Protocol):
    def observe(self, pid: int) -> dict[str, Any] | None: ...


IDENTITY_KEYS = (
    "host_id",
    "boot_id",
    "pid",
    "process_start_time",
    "containment_id",
)


def reconcile_lease(
    registry: Registry,
    lease_id: str,
    observer: Observer,
    *,
    expected_generation: int | None = None,
    ownership_token: bytes | None = None,
) -> dict[str, Any]:
    lease = registry.get_lease(lease_id)
    expected = lease["resource_identity"]
    try:
        observed = observer.observe(expected["pid"])
    except ObservationUnavailable:
        classification = "UNREACHABLE"
        target_state = (
            "QUARANTINED"
            if lease["state"] in {"STARTING", "ACTIVE", "SUSPECT"}
            else None
        )
        observed = None
    else:
        if observed is None:
            classification = "MISSING"
            target_state = (
                "MISSING" if lease["state"] in {"ACTIVE", "SUSPECT"} else None
            )
        else:
            matches = all(
                observed.get(key) == expected.get(key) for key in IDENTITY_KEYS
            )
            expected_executable = expected.get("executable_path")
            observed_executable = observed.get("executable_path")
            if expected_executable and observed_executable:
                matches = matches and observed_executable == expected_executable
            classification = "MATCH" if matches else "MISMATCH"
            target_state = (
                None
                if matches
                else (
                    "QUARANTINED"
                    if lease["state"] in {"STARTING", "ACTIVE", "SUSPECT"}
                    else None
                )
            )
    current = registry.record_reconciliation(
        lease_id,
        classification=classification,
        observed_identity=observed,
        target_state=target_state,
        expected_generation=expected_generation,
        ownership_token=ownership_token,
    )
    return {
        "lease_id": lease_id,
        "classification": classification,
        "state": current["state"],
    }
