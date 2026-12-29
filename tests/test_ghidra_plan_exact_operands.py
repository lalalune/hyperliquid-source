import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tempfile

_art = types.ModuleType("artifacts")
_art.ROOT = Path(".")
_art.check = lambda *a: None
_art.manifest_item = lambda *a: {}
sys.modules["artifacts"] = _art
_doc = types.ModuleType("doctor")
_doc.locate_ghidra = lambda: None
sys.modules["doctor"] = _doc

import ghidra_plan as m


class _P(type(Path())):
    pass


class ExactOperands(unittest.TestCase):
    def _paths(self, root):
        ghidra = root / "ghidra"
        (ghidra / "support").mkdir(parents=True)
        (ghidra / "support" / "analyzeHeadless").write_text("")
        (ghidra / "support" / "analyzeHeadless.bat").write_text("")
        return ghidra, root / "proj", root / "hl-node", root / "log.txt"

    def test_malformed_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            ghidra, proj, binary, log = self._paths(Path(tmp))
            good = [ghidra, proj, "hl-node-115", binary, log]
            for i in (0, 1, 3, 4):
                for bad in (str(good[i]), 123, None, _P(str(good[i]))):
                    args = list(good)
                    args[i] = bad
                    with self.assertRaises(ValueError, msg=repr((i, bad))):
                        m.render_import_plan(*args, windows=False)

    def test_well_formed_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            ghidra, proj, binary, log = self._paths(Path(tmp))
            plan = m.render_import_plan(ghidra, proj, "hl-node-115",
                                        binary, log, windows=False)
            self.assertIn("analyzeHeadless", plan)
            self.assertIn("-import", plan)
            plan = m.render_import_plan(ghidra, proj, "hl-node-115",
                                        binary, log, windows=True)
            self.assertIn("PowerShell", plan)


if __name__ == "__main__":
    unittest.main()
