"""RE-012 #3927. Complete boxed startup cleanup, Linux x86-64 node #115."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-nested-startup-drop"
V = runpy.run_path(str(PACKET/"verify.py"))
ROOT = hex(V["START"])


class NestedStartupDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["uc"].load_target()
        cls.records = json.loads((PACKET/"compiler.json").read_bytes())

    def test_body_and_tables(self):
        code, data, record = V["compare"](self.image, self.records)
        self.assertEqual(code, (PACKET/"placed.bin").read_bytes())
        self.assertEqual(data, (PACKET/"tables.bin").read_bytes())
        expected = json.loads((PACKET/"records.json").read_bytes())
        self.assertEqual(len(expected.pop("shift_differences")), 10)
        self.assertEqual(record, expected)
        self.assertEqual(record["cases"], [[38, 894, 894, 173, 90, 246], [124, 691, 691, 330, 319, 358]])
        self.assertEqual([row["fixed_equal"] for row in record["comparisons"]],
                         [1292, 148, 169, 3080, 105, 200, 77])

    def test_live_boolean(self):
        shifted = json.loads((PACKET/"shift.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "fixed bytes"):
            V["fixed"](self.image, V["START"], shifted)

    def test_switch_and_arc(self):
        for idx in range(12):
            bad = deepcopy(self.records[ROOT])
            bad["table_addends"][idx] ^= 1
            with self.subTest(index=idx), self.assertRaises(ValueError):
                V["tables"](self.image, bad)
        with patch.dict(self.image.slots, {0x64E7220: self.image.slots[0x64E7250]}):
            with self.assertRaisesRegex(ValueError, "GOT"):
                V["compare"](self.image, self.records)

    def test_nested_drop_and_unwind(self):
        bad = deepcopy(self.records)
        fn = bad[ROOT]["fields"]
        fn[8]["symbol"] = fn[9]["symbol"]
        with self.assertRaisesRegex(ValueError, "placed bytes"):
            V["compare"](self.image, bad)
        for va in V["FUNCTIONS"]:
            bad = deepcopy(self.records)
            bad[hex(va)]["unwind"]["lsda"] = ""
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "unwind"):
                V["compare"](self.image, bad)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-nested-startup-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiler.json', 'joined.rs', 'offline.log', 'placed.bin', 'records.json', 'shift.json', 'tables.bin', 'verify.py'])
        names = {"README.md", "build.sh", "joined.rs", "verify.py", "records.json", "placed.bin",
                 "compiler.json", "tables.bin", "shift.json", "offline.log"}
        for line in (PACKET/"MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertIn(name, names)
            names.remove(name)
            self.assertEqual(sha256((PACKET/name).read_bytes()).hexdigest(), digest, name)
        self.assertFalse(names)
