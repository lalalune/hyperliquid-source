"""PR-limit workflow changes must be checked before they merge.

pr-open-limit.yml triggers on workflow_run/schedule/dispatch from the
default branch, never on pull_request, and verify.yml's test selection
matched neither it nor pr-intake-signal.yml. A syntax error in the
embedded Python, or renaming the intake workflow so the workflow_run
trigger no longer matches its name, therefore merged unchecked and
only surfaced as failing or silently absent limit runs on main.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PrLimitWorkflowTests(unittest.TestCase):
    def test_embedded_python_compiles(self):
        workflow = (ROOT / ".github/workflows/pr-open-limit.yml").read_text()
        block = workflow.split("        run: |\n", 1)[1]
        lines = []
        for line in block.splitlines():
            if line.startswith("          "):
                lines.append(line[10:])
            elif not line.strip():
                lines.append("")
            else:
                break
        compile("\n".join(lines), "pr-open-limit.yml", "exec")

    def test_intake_name_matches_workflow_run_trigger(self):
        intake = (ROOT / ".github/workflows/pr-intake-signal.yml").read_text()
        limit = (ROOT / ".github/workflows/pr-open-limit.yml").read_text()
        self.assertIn("name: PR intake signal", intake)
        self.assertIn('workflows: ["PR intake signal"]', limit)

    def test_verify_selection_runs_this_file_for_limit_workflows(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        self.assertIn(
            "git diff --name-only HEAD^1 HEAD -- "
            ".github/workflows/pr-open-limit.yml "
            ".github/workflows/pr-intake-signal.yml",
            workflow)
        self.assertIn(
            "echo tests/test_pr_limit_workflows_115.py >> changed.txt",
            workflow)


if __name__ == "__main__":
    unittest.main()
