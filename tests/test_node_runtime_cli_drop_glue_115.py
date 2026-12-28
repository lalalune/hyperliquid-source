"""Static RE-012 #3927 checks for the CLI future cancellation probe."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1]/"research/work-items/RE-012-i3927-cli-drop-glue"
V = runpy.run_path(str(P/"verify.py"))


class CliDropGlue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["uc"].load_target()
        cls.compiler = json.loads((P/"compiler.json").read_bytes())
        cls.fold = json.loads((P/"fold.json").read_bytes())

    def test_cancellation(self):
        body, table, result = V["compare"](self.image, self.compiler, self.fold)
        self.assertEqual(result, json.loads((P/"records.json").read_bytes()))
        self.assertEqual(body, self.image.body(0x2A9AE10, 1710))
        self.assertEqual(body, (P/"placed.bin").read_bytes())
        self.assertEqual(table, (P/"tables.bin").read_bytes())
        row, = result["records"]
        self.assertEqual(row["cases"], [47, 228, 105, 185, 71, 252, 332, 199, 574, 88, 402])
        self.assertEqual((row["raw_equal"], row["fixed_equal"]), (1538, 1518))
        self.assertEqual(row["handoff"], [0x2AE4BF2, 0x2AE4C14, 0x2AE4D85, 0x2AE4DA8])
        self.assertEqual(len(row["callers"]), 9)
        self.assertEqual(row["handoff_nodes"], 81)

    def test_control_and_table(self):
        with self.assertRaisesRegex(ValueError, "body extent"):
            V["place"](self.image, self.fold)
        with self.assertRaisesRegex(ValueError, "folded control"):
            V["compare"](self.image, self.compiler, self.compiler)
        for j in range(11):
            bad = deepcopy(self.compiler)
            bad["addends"][j] ^= 1
            with self.subTest(j=j), self.assertRaises(ValueError):
                V["table"](self.image, bad)

    def test_placement(self):
        for index in range(48):
            bad = deepcopy(self.compiler)
            bad["fields"][index]["addend"] += 1
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "addend"):
                V["place"](self.image, bad)
        bad = deepcopy(self.compiler)
        bad["fields"][1]["symbol"] = bad["fields"][2]["symbol"]
        with self.assertRaisesRegex(ValueError, "placed bytes"):
            V["place"](self.image, bad)
        with patch.dict(self.image.slots, {0x64DFDC8: self.image.slots[0x64DFDB8]}):
            with self.assertRaisesRegex(ValueError, "GOT binding"):
                V["place"](self.image, self.compiler)

    def test_corruption(self):
        for name, value, error in [
            ("one", "00"*32, "reset constant"),
            ("body", "00"+self.compiler["body"][2:], "fixed bytes"),
            ("unwind", dict(self.compiler["unwind"], lsda="00"), "unwind"),
        ]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, error):
                V["place"](self.image, dict(self.compiler, **{name: value}))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-cli-drop-glue/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'cli.rs', 'compiler.json', 'fold.json', 'offline.log', 'placed.bin', 'records.json', 'tables.bin', 'verify.py'])
        for line in (P/"MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(sha256((P/name).read_bytes()).hexdigest(), digest)
