from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.broker import BrokerCore
from obveri.broker_actions import GoldenPathActionError
from obveri.broker_state import BrokerStateStore


class BrokerProtocolTests(unittest.TestCase):
    def request(self, *, request_id: str = "request-0001", value: int = 7):
        return {
            "protocol_version": 1,
            "request_id": request_id,
            "action": "echo",
            "payload": {"value": value},
        }

    def test_same_request_id_and_payload_executes_once_and_replays_exact_response(self):
        calls: list[dict[str, int]] = []

        def echo(payload):
            calls.append(payload)
            return {"echo": payload["value"]}

        broker = BrokerCore(actions={"echo": echo}, broker_epoch="epoch-test")

        first = broker.handle(self.request())
        replay = broker.handle(self.request())

        self.assertEqual(first, replay)
        self.assertEqual(calls, [{"value": 7}])
        self.assertEqual(
            first,
            {
                "protocol_version": 1,
                "request_id": "request-0001",
                "broker_epoch": "epoch-test",
                "ok": True,
                "result": {"echo": 7},
            },
        )

    def test_request_id_reuse_with_different_payload_fails_closed_without_execution(
        self,
    ):
        calls = 0

        def echo(payload):
            nonlocal calls
            calls += 1
            return payload

        broker = BrokerCore(actions={"echo": echo}, broker_epoch="epoch-test")
        accepted = broker.handle(self.request(value=7))
        conflict = broker.handle(self.request(value=8))

        self.assertTrue(accepted["ok"])
        self.assertEqual(calls, 1)
        self.assertEqual(conflict["ok"], False)
        self.assertEqual(conflict["error"]["code"], "REQUEST_ID_CONFLICT")
        self.assertNotIn("result", conflict)

    def test_durable_journal_prevents_reexecution_after_broker_restart(self):
        calls = 0

        def echo(payload):
            nonlocal calls
            calls += 1
            return {"echo": payload["value"]}

        with tempfile.TemporaryDirectory() as directory:
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-one"
            ) as first_store:
                first = BrokerCore(
                    actions={"echo": echo},
                    broker_epoch="epoch-one",
                    journal=first_store,
                ).handle(self.request())
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-two"
            ) as second_store:
                replay = BrokerCore(
                    actions={"echo": echo},
                    broker_epoch="epoch-two",
                    journal=second_store,
                ).handle(self.request())

        self.assertEqual(replay, first)
        self.assertEqual(calls, 1)

    def test_uncertain_begin_persistence_blocks_action_and_retry(self):
        calls = 0

        def echo(payload):
            nonlocal calls
            calls += 1
            return payload

        with tempfile.TemporaryDirectory() as directory:
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-one"
            ) as state:
                broker = BrokerCore(
                    actions={"echo": echo}, broker_epoch="epoch-one", journal=state
                )
                with mock.patch.object(
                    state, "_write", side_effect=OSError("injected")
                ):
                    first = broker.handle(self.request())
                retry = broker.handle(self.request())

                self.assertEqual(first["error"]["code"], "JOURNAL_UNAVAILABLE")
                self.assertEqual(retry["error"]["code"], "REQUEST_INDETERMINATE")
                self.assertEqual(calls, 0)

    def test_uncertain_completion_persistence_never_replays_memory_success(self):
        calls = 0

        def echo(payload):
            nonlocal calls
            calls += 1
            return payload

        with tempfile.TemporaryDirectory() as directory:
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-one"
            ) as state:
                broker = BrokerCore(
                    actions={"echo": echo}, broker_epoch="epoch-one", journal=state
                )
                original_write = state._write
                writes = 0

                def fail_completion_write():
                    nonlocal writes
                    writes += 1
                    if writes == 2:
                        raise OSError("injected")
                    original_write()

                with mock.patch.object(state, "_write", side_effect=fail_completion_write):
                    first = broker.handle(self.request())
                retry = broker.handle(self.request())

                self.assertEqual(first["error"]["code"], "JOURNAL_UNAVAILABLE")
                self.assertEqual(retry["error"]["code"], "REQUEST_INDETERMINATE")
                self.assertEqual(calls, 1)

    def test_pending_request_after_restart_is_blocked_without_reexecution(self):
        calls = 0
        request = self.request()
        fingerprint = hashlib.sha256(
            json.dumps(
                request,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

        def echo(payload):
            nonlocal calls
            calls += 1
            return payload

        with tempfile.TemporaryDirectory() as directory:
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-one"
            ) as first_store:
                first_store.begin_request("request-0001", fingerprint=fingerprint)
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-two"
            ) as second_store:
                response = BrokerCore(
                    actions={"echo": echo},
                    broker_epoch="epoch-two",
                    journal=second_store,
                ).handle(request)

        self.assertEqual(response["ok"], False)
        self.assertEqual(response["error"]["code"], "REQUEST_INDETERMINATE")
        self.assertEqual(calls, 0)

    def test_declared_read_only_probe_does_not_grow_durable_request_journal(self):
        calls = 0

        def probe(payload):
            nonlocal calls
            calls += 1
            return {"classification": "MATCH", "lease_id": payload["lease_id"]}

        with tempfile.TemporaryDirectory() as directory:
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-probe"
            ) as state:
                broker = BrokerCore(
                    actions={"probe": probe},
                    broker_epoch="epoch-probe",
                    journal=state,
                    unjournaled_actions={"probe"},
                )
                initial_size = state.path.stat().st_size
                for index in range(10_000):
                    response = broker.handle(
                        {
                            "protocol_version": 1,
                            "request_id": f"probe-request-{index:04d}",
                            "action": "probe",
                            "payload": {"lease_id": "lease-probe-001"},
                        }
                    )
                    self.assertTrue(response["ok"], response)

                self.assertEqual(calls, 10_000)
                self.assertEqual(state.snapshot()["requests"], {})
                self.assertEqual(state.path.stat().st_size, initial_size)

    def test_unjournaled_probe_rejects_ids_reserved_by_durable_requests(self):
        probe_calls = 0

        def echo(payload):
            return payload

        def probe(payload):
            nonlocal probe_calls
            probe_calls += 1
            return {"classification": "MATCH", "lease_id": payload["lease_id"]}

        with tempfile.TemporaryDirectory() as directory:
            with BrokerStateStore.open(
                directory, broker_epoch="epoch-probe"
            ) as state:
                broker = BrokerCore(
                    actions={"echo": echo, "probe": probe},
                    broker_epoch="epoch-probe",
                    journal=state,
                    unjournaled_actions={"probe"},
                )
                durable = broker.handle(self.request())
                collision = broker.handle(
                    {
                        "protocol_version": 1,
                        "request_id": "request-0001",
                        "action": "probe",
                        "payload": {"lease_id": "lease-probe-001"},
                    }
                )
                fresh_request = {
                    "protocol_version": 1,
                    "request_id": "probe-request-fresh",
                    "action": "probe",
                    "payload": {"lease_id": "lease-probe-001"},
                }
                first_probe = broker.handle(fresh_request)
                second_probe = broker.handle(fresh_request)

                self.assertTrue(durable["ok"], durable)
                self.assertFalse(collision["ok"], collision)
                self.assertEqual(collision["error"]["code"], "REQUEST_ID_CONFLICT")
                self.assertTrue(first_probe["ok"], first_probe)
                self.assertTrue(second_probe["ok"], second_probe)
                self.assertEqual(probe_calls, 2)
                self.assertEqual(set(state.snapshot()["requests"]), {"request-0001"})

    def test_unknown_or_malformed_envelope_fails_closed_without_dispatch(self):
        calls = 0

        def echo(payload):
            nonlocal calls
            calls += 1
            return payload

        broker = BrokerCore(actions={"echo": echo}, broker_epoch="epoch-test")
        cases = [
            None,
            {},
            {**self.request(), "unexpected": True},
            {**self.request(), "protocol_version": 2},
            {**self.request(), "request_id": "short"},
            {**self.request(), "action": "missing"},
            {**self.request(), "payload": []},
        ]

        for malformed in cases:
            with self.subTest(malformed=malformed):
                response = broker.handle(malformed)
                self.assertEqual(response["ok"], False)
                self.assertIn("code", response["error"])

        self.assertEqual(calls, 0)

    def test_action_errors_return_stable_safe_codes_without_internal_details(self):
        def blocked(_payload):
            raise GoldenPathActionError(
                "cleanup needs an operator retry", code="CLEANUP_BLOCKED"
            )

        response = BrokerCore(
            actions={"echo": blocked}, broker_epoch="epoch-test"
        ).handle(self.request())

        self.assertEqual(response["error"]["code"], "CLEANUP_BLOCKED")
        self.assertEqual(
            response["error"]["message"], "cleanup needs an operator retry"
        )

    def test_unexpected_action_errors_are_redacted_as_internal_error(self):
        def broken(_payload):
            raise RuntimeError("sensitive internal detail")

        response = BrokerCore(
            actions={"echo": broken}, broker_epoch="epoch-test"
        ).handle(self.request())

        self.assertEqual(response["error"]["code"], "INTERNAL_ERROR")
        self.assertNotIn("sensitive", response["error"]["message"])


if __name__ == "__main__":
    unittest.main()
