"""Small, strict request core for the local Obveri broker."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections.abc import Callable, Mapping
from typing import Any, Protocol

PROTOCOL_VERSION = 1
_ENVELOPE_KEYS = frozenset({"protocol_version", "request_id", "action", "payload"})
_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_ACTION = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")

Action = Callable[[dict[str, Any]], dict[str, Any]]


class RequestJournal(Protocol):
    def request_record(self, request_id: str) -> dict[str, Any] | None: ...

    def begin_request(self, request_id: str, *, fingerprint: str) -> None: ...

    def finish_request(
        self, request_id: str, *, fingerprint: str, response: dict[str, Any]
    ) -> None: ...


class BrokerSafeError(RuntimeError):
    """A deliberately caller-visible broker failure with a stable safe code."""

    def __init__(self, message: str, *, code: str) -> None:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", code):
            raise ValueError("broker error code is invalid")
        super().__init__(message)
        self.code = code


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


class BrokerCore:
    """Validate, dispatch and deduplicate requests within one broker epoch."""

    def __init__(
        self,
        *,
        actions: Mapping[str, Action],
        broker_epoch: str | None = None,
        journal: RequestJournal | None = None,
        unjournaled_actions: set[str] | frozenset[str] = frozenset(),
        _fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.broker_epoch = broker_epoch or secrets.token_hex(16)
        self._actions = dict(actions)
        if not set(unjournaled_actions).issubset(self._actions):
            raise ValueError("unjournaled actions must be registered actions")
        self._unjournaled_actions = frozenset(unjournaled_actions)
        self._journal = journal
        # Private trusted-composition seam for wrapper fault-matrix tests only.
        self._fault_hook = _fault_hook
        self._seen: dict[str, tuple[str, dict[str, Any]]] = {}

    def _error(self, request_id: str | None, code: str, message: str) -> dict[str, Any]:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "request_id": request_id,
            "broker_epoch": self.broker_epoch,
            "ok": False,
            "error": {"code": code, "message": message},
        }

    def handle(self, request: Any) -> dict[str, Any]:
        request_id = (
            request.get("request_id")
            if isinstance(request, dict) and isinstance(request.get("request_id"), str)
            else None
        )
        if not isinstance(request, dict) or set(request) != _ENVELOPE_KEYS:
            return self._error(
                request_id, "INVALID_REQUEST", "request envelope is invalid"
            )
        if (
            type(request["protocol_version"]) is not int
            or request["protocol_version"] != PROTOCOL_VERSION
        ):
            return self._error(
                request_id, "UNSUPPORTED_PROTOCOL", "protocol version is unsupported"
            )
        if not _REQUEST_ID.fullmatch(request["request_id"]):
            return self._error(None, "INVALID_REQUEST_ID", "request ID is invalid")
        request_id = request["request_id"]
        action = request["action"]
        if not isinstance(action, str) or not _ACTION.fullmatch(action):
            return self._error(request_id, "INVALID_ACTION", "action is invalid")
        if action not in self._actions:
            return self._error(request_id, "UNKNOWN_ACTION", "action is not supported")
        if not isinstance(request["payload"], dict):
            return self._error(
                request_id, "INVALID_PAYLOAD", "payload must be an object"
            )

        try:
            request_bytes = _canonical_bytes(request)
        except (TypeError, ValueError):
            return self._error(
                request_id, "INVALID_PAYLOAD", "payload must be canonical JSON"
            )
        fingerprint = hashlib.sha256(request_bytes).hexdigest()
        deduplicate = action not in self._unjournaled_actions
        journal = self._journal if deduplicate else None
        prior = self._seen.get(request_id) if deduplicate else None
        durable_record = None
        if self._journal is not None:
            try:
                durable_record = self._journal.request_record(request_id)
            except Exception:  # noqa: BLE001 - protocol boundary hides internal failures
                return self._error(
                    request_id, "JOURNAL_UNAVAILABLE", "request journal is unavailable"
                )
        if not deduplicate:
            if durable_record is not None or request_id in self._seen:
                return self._error(
                    request_id,
                    "REQUEST_ID_CONFLICT",
                    "request ID was already used for durable content",
                )
        elif durable_record is not None:
            if durable_record["fingerprint"] != fingerprint:
                return self._error(
                    request_id,
                    "REQUEST_ID_CONFLICT",
                    "request ID was already used for different content",
                )
            if durable_record["status"] == "PENDING":
                return self._error(
                    request_id,
                    "REQUEST_INDETERMINATE",
                    "prior request completion is indeterminate",
                )
            return durable_record["response"]
        elif prior is not None:
            prior_fingerprint, prior_response = prior
            if prior_fingerprint != fingerprint:
                return self._error(
                    request_id,
                    "REQUEST_ID_CONFLICT",
                    "request ID was already used for different content",
                )
            return prior_response

        if journal is not None:
            try:
                journal.begin_request(request_id, fingerprint=fingerprint)
            except Exception:  # noqa: BLE001 - protocol boundary hides internal failures
                return self._error(
                    request_id, "JOURNAL_UNAVAILABLE", "request journal is unavailable"
                )

        try:
            result = self._actions[action](request["payload"])
            if not isinstance(result, dict):
                raise TypeError("broker actions must return an object")
            _canonical_bytes(result)
        except BrokerSafeError as exc:
            response = self._error(request_id, exc.code, str(exc))
        except Exception:  # noqa: BLE001 - protocol boundary hides internal failures
            response = self._error(
                request_id, "INTERNAL_ERROR", "broker action failed internally"
            )
        else:
            response = {
                "protocol_version": PROTOCOL_VERSION,
                "request_id": request_id,
                "broker_epoch": self.broker_epoch,
                "ok": True,
                "result": result,
            }
        if journal is not None:
            try:
                if (
                    self._fault_hook is not None
                    and action == "status"
                    and response.get("ok") is True
                    and response.get("result", {}).get("classification") == "EXITED"
                ):
                    self._fault_hook(
                        "journal_completion",
                        {"action": "status", "classification": "EXITED"},
                    )
                journal.finish_request(
                    request_id, fingerprint=fingerprint, response=response
                )
            except Exception:  # noqa: BLE001 - protocol boundary hides internal failures
                return self._error(
                    request_id,
                    "JOURNAL_UNAVAILABLE",
                    "request outcome could not be committed",
                )
        if deduplicate:
            self._seen[request_id] = (fingerprint, response)
        return response
