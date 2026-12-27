"""PR-limit runs must not cancel each other's pending checks.

The concurrency group was keyed on the workflow_run head SHA alone.
Unrelated pull requests can share a head SHA (for example opened
directly from a main tip), and GitHub cancels a pending run when a
newer run joins the same concurrency group even with
cancel-in-progress: false, so the pending PR's limit check was
silently dropped. Group by head repository and branch instead: that
still serializes runs for the same PR, which is what the group is for.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PrOpenLimitConcurrencyTest(unittest.TestCase):
    def test_group_is_head_repository_and_branch_not_sha(self):
        workflow = (
            ROOT / ".github" / "workflows" / "pr-open-limit.yml"
        ).read_text(encoding="utf-8")
        self.assertNotIn("workflow_run.head_sha || github.run_id", workflow)
        self.assertIn(
            "github.event.workflow_run.head_repository.full_name",
            workflow,
        )
        self.assertIn("github.event.workflow_run.head_branch", workflow)
        self.assertIn("cancel-in-progress: false", workflow)


if __name__ == "__main__":
    unittest.main()
