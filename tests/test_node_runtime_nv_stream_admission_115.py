"""RE-012 #3927, check the full #115 NV stream admission FDE."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-nv-stream-admission"


class NvStreamAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = runpy.run_path(str(PACKET/"verify.py"))
        cls.image = cls.verify["load_target"]()
        cls.builds = json.loads((PACKET/"compiler.json").read_bytes())

    def test_placement_and_selection(self):
        record, body = self.verify["measure"](self.image, self.builds)
        self.assertEqual(body, self.image.body(0x5A89540, 660))
        self.assertEqual(record, json.loads((PACKET/"records.json").read_bytes()))
        self.assertEqual(len(record["fields"]), 17)
        self.assertEqual(record["comparisons"]["candidate"]["raw_equal_bytes"], 603)
        self.assertFalse(record["comparisons"]["alternate"]["relocation_qualified"])
        self.assertEqual([r["offset"] for r in record["fields"] if r["pointee"] == 0x5962620],
                         [406, 486])
        self.assertEqual([(r["offset"], r["addend"]) for r in record["fields"] if r["kind"] == 2],
                         [(222, 7), (233, -4)])

    def test_swapped_release_rejected(self):
        slots = dict(self.image.slots)
        slots[0x64E4F98] = slots[0x64E4FA0]
        with self.assertRaisesRegex(ValueError, "GOT destination"):
            self.verify["place"](self.builds["candidate"], slots)

    def test_replay(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET/"verify.py")], cwd=ROOT,
                             text=True, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertEqual(run.stdout, (PACKET/"offline.log").read_text())
