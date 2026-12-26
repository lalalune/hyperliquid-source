"""The devcontainer must ship bubblewrap for the offline harness test.

tests/test_offline_differential_harness_115.py asserts the harness
self-test passes at least 9 controls. Without a real bwrap on PATH,
run_self_test returns a no_sandbox summary with zero controls passed,
so the test fails. CI installs bubblewrap (and loads Ubuntu's
Bubblewrap AppArmor profile) for exactly this test, but the Ubuntu
24.04 devcontainer image installed no bubblewrap at all, so
``make test`` could never pass that test in the devcontainer.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DevcontainerBubblewrapTest(unittest.TestCase):
    def test_dockerfile_installs_bubblewrap_like_ci(self):
        dockerfile = (ROOT / ".devcontainer" / "Dockerfile").read_text(
            encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "verify.yml").read_text(
            encoding="utf-8")
        # CI premise: the tests job installs bubblewrap for the harness.
        self.assertIn("bubblewrap", workflow)
        apt_lines = [line for line in dockerfile.splitlines()
                     if "apt-get install" in line
                     or line.strip().startswith(("ca-certificates", "bubblewrap"))]
        self.assertTrue(
            any("bubblewrap" in line for line in apt_lines),
            "devcontainer Dockerfile does not install bubblewrap; "
            "the offline harness test fails there with zero controls")


if __name__ == "__main__":
    unittest.main()
