"""Strict JSON decoding shared by trust-boundary and durable-state readers."""

from __future__ import annotations

import json
from typing import Any


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON value is forbidden: {value}")


def _no_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def loads_strict(value: str | bytes) -> Any:
    """Decode UTF-8 JSON while rejecting duplicates and non-finite numbers."""

    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="strict")
    if not isinstance(value, str):
        raise TypeError("strict JSON input must be text or bytes")
    return json.loads(
        value,
        object_pairs_hook=_no_duplicate_object,
        parse_constant=_reject_constant,
    )
