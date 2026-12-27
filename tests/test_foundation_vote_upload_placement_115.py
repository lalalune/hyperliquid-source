"""RE-001 #3906. Check three complete FDEs, six compiler tables and operand controls."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-vote-upload-placement"
replay = runpy.run_path(str(PACKET / "replay.py"))


class VoteUploadPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / "inputs.json").read_bytes())["windows"]
        cls.w = cls.rows[1]
        cls.raw = replay["AUDIT"]["load_source_bytes"](dict(cls.w, size=9346))
        cls.fields = replay["AUDIT"]["load_relocations"](cls.w)

    def test_code_and_tables(self):
        with redirect_stdout(StringIO()):
            code, tables = replay["compare"](self.rows)
        self.assertEqual(len(code), 24753)
        self.assertEqual(len(tables), 1096)
        self.assertEqual(code, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(tables, (PACKET / "jumps.bin").read_bytes())
        self.assertNotEqual(tables[:548], tables[548:])
        self.assertNotEqual(code[6061:15407], code[15407:])

    def test_wrong_copy_and_missing_relocation(self):
        placed = (PACKET / "placed.bin").read_bytes()[6061:15407]
        self.assertEqual(placed, replay["fill"](0x2d9b800, self.raw, self.fields))
        self.assertNotEqual(placed, replay["fill"](0x3cc0bb0, self.raw, self.fields))
        self.assertNotEqual(placed, replay["fill"](0x2d9b800, self.raw, self.fields[1:]))
        with self.assertRaisesRegex(SystemExit, "overlapping"):
            replay["fill"](0x2d9b800, self.raw, self.fields[:1]+self.fields)

    def test_wrong_table_and_branch(self):
        fields = deepcopy(self.fields)
        tables = [f for f in fields if "table" in f]
        self.assertEqual([len(f["table"]) for f in tables], [113, 18, 6])
        tables[1]["addend"] += 4
        with self.assertRaisesRegex(SystemExit, "section offsets"):
            replay["fill"](0x2d9b800, self.raw, fields)
        raw = (PACKET / "jumps.bin").read_bytes()[:452]
        entries = tables[0]["table"]
        entries[0] += 1
        self.assertNotEqual(replay["table_bytes"](0x2d9b800, 0x615474, entries), raw)
        entries[0] = 9346
        with self.assertRaisesRegex(SystemExit, "leaves FDE"):
            replay["table_bytes"](0x2d9b800, 0x615474, entries)
