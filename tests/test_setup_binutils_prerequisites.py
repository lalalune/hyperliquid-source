"""setup.sh must check the GNU binutils tools doctor requires.

tools/doctor.py lists objdump and readelf as required (analysis_ready is
False without them) and the README names GNU binutils as a prerequisite,
but scripts/setup.sh only checked git/python3/rg/gpg/rustup/git-lfs. On a
host without binutils setup therefore ran to completion -- LFS pull,
submodules, both Rust toolchains, the .venv -- and only the documented
next step, `make doctor`, reported the missing tools.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SetupBinutilsPrerequisiteTests(unittest.TestCase):
    def test_setup_checks_objdump_and_readelf(self):
        setup = (ROOT / "scripts/setup.sh").read_text(encoding="utf-8")
        match = re.search(r"for tool in ([^;]+); do", setup)
        self.assertIsNotNone(match)
        checked = match.group(1).split()
        for tool in ("objdump", "readelf"):
            self.assertIn(tool, checked)

    def test_doctor_still_requires_them(self):
        doctor = (ROOT / "tools/doctor.py").read_text(encoding="utf-8")
        self.assertIn("probe_gnu(name) for name in ['objdump', 'readelf']", doctor)


if __name__ == "__main__":
    unittest.main()
