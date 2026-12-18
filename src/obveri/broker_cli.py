"""Command-line entry point for the local Golden Path broker."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

from .broker_service import BrokerClient, BrokerService


class _UsageError(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _UsageError(message)


def build_parser(*, prog: str = "obveri-broker") -> argparse.ArgumentParser:
    parser = _Parser(prog=prog)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--registry", required=True)
    serve.add_argument("--state-dir", required=True)
    call = commands.add_parser("call")
    call.add_argument("--state-dir", required=True)
    call.add_argument("--request-id", required=True)
    call.add_argument(
        "--action", choices=("start", "status", "closeout"), required=True
    )
    call.add_argument("--payload-json", required=True)
    return parser


def _print(value) -> None:
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


def _payload(value: str):
    if value.startswith("@"):
        value = Path(value[1:]).read_text(encoding="utf-8")
    parsed = json.loads(value)
    if not isinstance(parsed, dict):
        raise _UsageError("payload JSON must be an object")
    return parsed


def main(argv: Sequence[str] | None = None, *, prog: str = "obveri-broker") -> int:
    try:
        arguments = build_parser(prog=prog).parse_args(argv)
        if arguments.command == "serve":
            with BrokerService.open(
                registry_path=arguments.registry,
                state_directory=arguments.state_dir,
            ) as service:
                _print(
                    {
                        "ok": True,
                        "state": "SERVING",
                        "state_directory": str(
                            Path(arguments.state_dir).expanduser().absolute()
                        ),
                    }
                )
                try:
                    service.serve()
                except KeyboardInterrupt:
                    return 130
            return 0
        client = BrokerClient.open(arguments.state_dir)
        response = client.call(
            request_id=arguments.request_id,
            action=arguments.action,
            payload=_payload(arguments.payload_json),
        )
        _print(response)
        return 0 if response.get("ok") is True else 2
    except (
        _UsageError,
        json.JSONDecodeError,
        OSError,
        ValueError,
        RuntimeError,
    ) as exc:
        _print(
            {
                "ok": False,
                "error": {
                    "code": "CLI_ERROR",
                    "message": str(exc) or type(exc).__name__,
                },
            }
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
