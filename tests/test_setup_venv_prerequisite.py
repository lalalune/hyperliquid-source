"""setup.sh must fail fast when python3 cannot create the .venv it installs into.

Debian/Ubuntu split venv support into the python3-venv package (the
devcontainer installs it explicitly): python3 itself is present and
3.11+, so every prerequisite setup.sh checked passed, and the missing
ensurepip only surfaced at ``python3 -m venv .venv`` -- after the Git
LFS pull, submodule init, both Rust toolchain installs and artifact
verification. The prerequisite check exists to fail before that work.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SetupVenvPrerequisiteTests(unittest.TestCase):
    def test_ensurepip_checked_before_expensive_setup_steps(self):
        setup = (ROOT / "scripts/setup.sh").read_text(encoding="utf-8")
        self.assertIn("import ensurepip", setup)
        check = setup.index("import ensurepip")
        self.assertLess(check, setup.index("git lfs pull"))
        self.assertLess(check, setup.index("python3 -m venv .venv"))

    def test_devcontainer_ships_the_venv_package_setup_needs(self):
        dockerfile = (ROOT / ".devcontainer" / "Dockerfile").read_text(
            encoding="utf-8")
        self.assertIn("python3-venv", dockerfile)


if __name__ == "__main__":
    unittest.main()
