"""RE-012 #3927. Suspended startup cleanup on Linux x86-64 node #115."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-suspended-startup"
V = runpy.run_path(str(P/"verify.py"))


class SuspendedStartup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["uc"].load_target()
        cls.compiler = json.loads((P/"compiler.json").read_bytes())

    def test_two_placements(self):
        data, result = V["compare"](self.image, self.compiler)
        self.assertEqual(data, (P/"placed.bin").read_bytes())
        expected = json.loads((P/"records.json").read_bytes())
        self.assertEqual(len(expected.pop("width_control")), 29)
        self.assertEqual(result, expected)
        self.assertEqual([r["raw_equal"] for r in result["records"]], [897, 902])
        self.assertEqual(len({r["start"] for r in result["helpers"]}), 7)
        self.assertEqual(len(result["differing_destinations"]), 26)
        for i, r in enumerate(result["records"]):
            self.assertEqual(r["fixed_equal"], 878)
            self.assertEqual(len(r["fields"]), 41)
            self.assertEqual(len(r["callers"]), 4)
            self.assertEqual(data[1042*i:1042*(i+1)], self.image.body(r["start"], 1042))
        self.assertNotEqual(data[:1042], data[1042:])

    def test_saved_width_and_fixed_bytes(self):
        shifted = json.loads((P/"shift.json").read_bytes())
        for branch in (0, 1):
            with self.assertRaisesRegex(ValueError, "fixed bytes"):
                V["place"](self.image, branch, "suspended", shifted)
        for index in (0, 15, 39, 520, 1022):
            changed = deepcopy(self.compiler["suspended"])
            code = bytearray.fromhex(changed["body"])
            code[index] ^= 1
            changed["body"] = code.hex()
            with self.subTest(offset=index), self.assertRaisesRegex(ValueError, "fixed bytes"):
                V["place"](self.image, 0, "suspended", changed)

    def test_wrong_version_and_slot(self):
        globals_ = V["bind"].__globals__
        with patch.dict(globals_["DIRECT"], {"5StateE": (0x2C86020, 0x2A97D80)}):
            for branch in (0, 1):
                with self.assertRaisesRegex(ValueError, "placed bytes"):
                    V["place"](self.image, branch, "suspended", self.compiler["suspended"])
        with patch.dict(self.image.slots, {0x64E7258: self.image.slots[0x64E7260]}):
            with self.assertRaisesRegex(ValueError, "GOT binding"):
                V["compare"](self.image, self.compiler)

    def test_all_unwind_records_and_operands(self):
        for key, record in self.compiler.items():
            bad = deepcopy(record)
            bad["unwind"]["lsda"] = "00"
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "unwind"):
                V["place"](self.image, 0, key, bad)
        for index in range(41):
            bad = deepcopy(self.compiler["suspended"])
            bad["fields"][index]["addend"] += 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                V["place"](self.image, 0, "suspended", bad)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-suspended-startup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiler.json', 'offline.log', 'owners.rs', 'placed.bin', 'records.json', 'shift.json', 'suspended.rs', 'verify.py'])
        names = {"README.md", "build.sh", "owners.rs", "suspended.rs", "verify.py", "records.json",
                 "placed.bin", "compiler.json", "shift.json", "offline.log"}
        for line in (P/"MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertIn(name, names)
            names.remove(name)
            self.assertEqual(sha256((P/name).read_bytes()).hexdigest(), digest)
        self.assertFalse(names)
