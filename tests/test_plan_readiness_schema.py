from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "plan-readiness.v1.schema.json"
EXAMPLE_PATH = ROOT / "examples" / "plan_readiness.example.json"


class PlanReadinessSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator(cls.schema, format_checker=FormatChecker())

    def assert_valid(self, record: dict[str, object]) -> None:
        errors = sorted(self.validator.iter_errors(record), key=lambda error: list(error.path))
        self.assertEqual([], errors, "\n".join(error.message for error in errors))

    def assert_invalid(self, record: dict[str, object]) -> None:
        self.assertTrue(list(self.validator.iter_errors(record)))

    def blocked_record(self) -> dict[str, object]:
        return {
            "schema_version": "obveri.plan-readiness/v1",
            "status": "blocked-awaiting-answers",
            "decision_owner": "human-product-owner",
            "product_outcome": {
                "target_user": None,
                "job_to_be_done": "Clarify the intended workflow before implementation.",
                "success_outcome": None,
                "primary_journey": None,
                "non_goals": None,
                "target_platforms": None,
            },
            "tech_stack": {
                "status": "proposed",
                "options_considered": [
                    {"name": "Option A", "tradeoffs": "Fast delivery with a lower visual ceiling."}
                ],
                "selected": None,
                "rationale": "The product outcome is still being clarified.",
                "approved_by": None,
            },
            "experience_contract": {
                "applicability": "required",
                "status": "missing",
                "reference_refs": [],
                "mockup_refs": [],
                "acceptance_checks": [],
                "approved_by": None,
                "not_applicable_rationale": None,
            },
            "questions": [
                {
                    "id": "Q-PRODUCT-001",
                    "category": "product",
                    "question": "Who is the primary user?",
                    "why_needed": "The answer changes the primary journey and acceptance checks.",
                    "options": ["Internal operator", "External customer"],
                    "recommendation": "Name one primary user before selecting the stack.",
                    "answer": None,
                    "owner": "human-product-owner",
                    "blocking": True,
                    "status": "open",
                    "affects": ["product-outcome", "tech-stack"],
                }
            ],
            "approval": {
                "status": "pending",
                "approved_by": None,
                "approved_at": None,
                "summary": "Waiting for product, stack and visual decisions.",
            },
        }

    def test_schema_and_approved_example_are_valid(self) -> None:
        self.assert_valid(self.example)

    def test_blocked_state_can_represent_unknowns_without_placeholders(self) -> None:
        self.assert_valid(self.blocked_record())

    def test_ready_state_requires_complete_plan_and_pending_final_approval(self) -> None:
        ready = copy.deepcopy(self.example)
        ready["status"] = "ready-for-human-review"
        ready["approval"] = {
            "status": "pending",
            "approved_by": None,
            "approved_at": None,
            "summary": "Complete plan awaiting final human approval.",
        }
        self.assert_valid(ready)

        for mutate in (
            lambda record: record["questions"][0].update(status="open", answer=None),
            lambda record: record["tech_stack"].update(status="proposed", approved_by=None),
            lambda record: record["experience_contract"].update(
                status="missing",
                reference_refs=[],
                mockup_refs=[],
                acceptance_checks=[],
                approved_by=None,
            ),
        ):
            invalid = copy.deepcopy(ready)
            mutate(invalid)
            self.assert_invalid(invalid)

        stale_approval = copy.deepcopy(ready)
        stale_approval["approval"].update(
            approved_by=stale_approval["decision_owner"],
            approved_at="2026-11-12T10:00:00Z",
        )
        self.assert_invalid(stale_approval)

    def test_non_visual_ready_plan_still_requires_measurable_acceptance(self) -> None:
        non_visual = copy.deepcopy(self.example)
        non_visual["experience_contract"] = {
            "applicability": "not-applicable",
            "status": "not-applicable-approved",
            "reference_refs": [],
            "mockup_refs": [],
            "acceptance_checks": ["The batch job exits zero and writes the expected signed report."],
            "approved_by": non_visual["decision_owner"],
            "not_applicable_rationale": "This work has no user-facing visual or motion behavior.",
        }
        self.assert_valid(non_visual)

        for field in ("acceptance_checks", "approved_by", "not_applicable_rationale"):
            invalid = copy.deepcopy(non_visual)
            invalid["experience_contract"][field] = [] if field == "acceptance_checks" else None
            self.assert_invalid(invalid)

    def test_blocked_state_requires_a_material_gap(self) -> None:
        invalid = copy.deepcopy(self.example)
        invalid["status"] = "blocked-awaiting-answers"
        invalid["approval"] = {
            "status": "pending",
            "approved_by": None,
            "approved_at": None,
            "summary": "Incorrectly marked blocked despite a complete plan.",
        }
        self.assert_invalid(invalid)

    def test_approved_state_rejects_pending_approval_or_unanswered_resolution(self) -> None:
        pending = copy.deepcopy(self.example)
        pending["approval"].update(status="pending", approved_by=None, approved_at=None)
        self.assert_invalid(pending)

        unanswered = copy.deepcopy(self.example)
        unanswered["questions"][0]["answer"] = None
        self.assert_invalid(unanswered)

        invalid_timestamp = copy.deepcopy(self.example)
        invalid_timestamp["approval"]["approved_at"] = "not-a-date"
        self.assert_invalid(invalid_timestamp)

    def test_approved_state_rejects_whitespace_only_material_values(self) -> None:
        mutations = (
            lambda record: record.update(decision_owner=" "),
            lambda record: record["product_outcome"].update(target_user=" "),
            lambda record: record["tech_stack"].update(selected=" "),
            lambda record: record["tech_stack"].update(rationale=" "),
            lambda record: record["experience_contract"].update(acceptance_checks=[" "]),
            lambda record: record["approval"].update(approved_by=" "),
            lambda record: record["approval"].update(summary=" "),
        )
        for mutate in mutations:
            invalid = copy.deepcopy(self.example)
            mutate(invalid)
            self.assert_invalid(invalid)

    def test_example_approval_attestations_match_decision_owner(self) -> None:
        owner = self.example["decision_owner"]
        self.assertEqual(owner, self.example["tech_stack"]["approved_by"])
        self.assertEqual(owner, self.example["experience_contract"]["approved_by"])
        self.assertEqual(owner, self.example["approval"]["approved_by"])


if __name__ == "__main__":
    unittest.main()
