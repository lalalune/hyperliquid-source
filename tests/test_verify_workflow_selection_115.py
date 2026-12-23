"""A pull request that changes only a test helper must run its importers.

The pull-request test selection in .github/workflows/verify.yml ran the
changed test files plus the tests that load a changed tool. A changed
helper under tests/ (pinned_tree.py and friends, imported by test files)
matched neither rule, so such a pull request selected no tests at all
and the breakage only surfaced in the full suite on main.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class VerifyWorkflowSelection(unittest.TestCase):
    def test_helper_changes_select_importers(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        # The caller-selection loop covers test helpers as well as tools,
        # and skips the test files themselves (already selected above).
        self.assertIn("'tools/*.py' 'tests/*.py'", workflow)
        self.assertIn("case \"$tool\" in tests/test*.py) continue ;; esac", workflow)

    def test_helpers_exist_to_be_selected(self):
        helpers = [
            path
            for path in (ROOT / "tests").glob("*.py")
            if not path.name.startswith("test")
        ]
        self.assertTrue(helpers)


if __name__ == "__main__":
    unittest.main()
