#!/usr/bin/env python3
"""import_ledgers(exclude=...) must leave out every named ledger, bulk included."""
import os, sys, tempfile, types, unittest
from pathlib import Path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
stub = types.ModuleType("unwind_compare_115")
stub.FIELDS = ["cfa", "lsda"]
sys.modules.setdefault("unwind_compare_115", stub)
import unwind_registry as mod

class Target:
    def __init__(self):
        # Per-instance: a class-level dict is shared by every Target,
        # so a consumer mutating one target's fdes (e.g. popping an
        # entry while importing) would leave later targets empty and
        # the exclude assertions below would pass vacuously.
        self.fdes = {0x1000: {"lsda": None}}
    def frame(self, va):
        return {"cfa": b"abcd", "lsda": None}

class Exclude(unittest.TestCase):
    def test_bulk_ledger_can_be_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bulk = root / mod.BULK_RESULTS
            bulk.parent.mkdir(parents=True)
            bulk.write_text("start\tresult\trecord\n1000\tpadding\t0123456789abcdef\n")
            self.assertIn(0x1000, mod.import_ledgers(Target(), root))
            self.assertEqual(mod.import_ledgers(Target(), root, exclude=[mod.BULK_RESULTS]), {})
            self.assertEqual(mod.import_ledgers(Target(), root, exclude=["./" + mod.BULK_RESULTS]), {})

if __name__ == "__main__":
    unittest.main()
