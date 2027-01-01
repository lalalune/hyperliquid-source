"""Pull-request test selection must cover workflow and manifest inputs.

The selection step in .github/workflows/verify.yml already special-cases
the devcontainer inputs and seeds the importer queue for data files a
tool loads. Three inputs were missing: pr-open-limit.yml (whose embedded
Python tests/test_pr_open_limit_isolation_115.py execs), package.json /
package-lock.json (read by tests/test_rea_launcher.py), and
provenance/imports.json + provenance/sources.json (loaded by
tools/verify_imports.py). A pull request touching only one of those
paths selected no covering test, so breakage surfaced on main instead.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class VerifyWorkflowSelectionGaps(unittest.TestCase):
    def test_pr_open_limit_change_selects_its_test(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        self.assertIn(
            "git diff --name-only HEAD^1 HEAD -- "
            ".github/workflows/pr-open-limit.yml",
            workflow,
        )
        self.assertIn(
            "echo tests/test_pr_open_limit_isolation_115.py >> changed.txt",
            workflow,
        )

    def test_package_manifests_select_rea_launcher_test(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        self.assertIn(
            "git diff --name-only HEAD^1 HEAD -- "
            "package.json package-lock.json",
            workflow,
        )
        self.assertIn(
            "echo tests/test_rea_launcher.py >> changed.txt", workflow
        )

    def test_provenance_manifests_seed_verify_imports(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        self.assertIn(
            "git diff --name-only HEAD^1 HEAD -- "
            "provenance/imports.json provenance/sources.json",
            workflow,
        )
        self.assertIn("tools/verify_imports.py", workflow)


if __name__ == "__main__":
    unittest.main()
