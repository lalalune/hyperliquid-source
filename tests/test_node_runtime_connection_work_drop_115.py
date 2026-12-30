"""RE-012 #3927. Work cancellation in the two node #115 connection polls."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1]/"research/work-items/RE-012-i3927-connection-work-drop"
V = runpy.run_path(str(P/"verify.py"))


class ConnectionWorkDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["uc"].load_target()
        cls.compiler = json.loads((P/"compiler.json").read_bytes())

    def test_two_paths(self):
        data, tables, result = V["compare"](self.image, self.compiler)
        self.assertEqual(data, (P/"placed.bin").read_bytes())
        self.assertEqual(tables, (P/"tables.bin").read_bytes())
        expected = json.loads((P/"records.json").read_bytes())
        self.assertEqual(expected.pop("permit_control"), {hex(va): [184, 852] for va in V["WORK"]})
        self.assertEqual(result, expected)
        self.assertEqual(result["differing_operands"], [28, 63, 502, 1015])
        for i, row in enumerate(result["records"]):
            self.assertEqual(row["cases"], [41, 208, 208, 214, 170, 329, 273, 194])
            self.assertEqual(row["raw_equal"], (1027, 1025)[i])
            self.assertEqual(row["fixed_equal"], 1006)
            self.assertEqual(len(row["callers"]), 7)
            self.assertEqual(len(row["poll_fields"]), 11)
            self.assertEqual(data[i*1206:(i+1)*1206], self.image.body(row["start"], 1206))
            self.assertEqual(row["fields"][1]["destination"], (0x5A8C9F0, 0x5A8EC60)[i])
        self.assertEqual([r["start"] for r in result["helpers"]], [0x2AC0710, 0x2AAD8A0, 0x2AC07C0])

    def test_permit_control(self):
        shift = json.loads((P/"shift.json").read_bytes())
        self.assertEqual(V["control"](self.compiler, shift),
                         {hex(va): [184, 852] for va in V["WORK"]})
        for va in V["WORK"]:
            with self.assertRaisesRegex(ValueError, "fixed bytes"):
                V["place"](self.image, va, {**self.compiler, **shift})
        with self.assertRaisesRegex(ValueError, "permit control"):
            V["control"](self.compiler, self.compiler)

    def test_tables_and_bindings(self):
        for va in V["WORK"]:
            for i in range(8):
                item = deepcopy(self.compiler[hex(va)])
                item["addends"][i] ^= 1
                with self.subTest(va=va, i=i), self.assertRaises(ValueError):
                    V["table"](self.image, va, item)
            for i in range(50):
                bad = deepcopy(self.compiler)
                bad[hex(va)]["fields"][i]["addend"] += 1
                with self.subTest(va=va, field=i), self.assertRaisesRegex(ValueError, "addend"):
                    V["place"](self.image, va, bad)
        for a, b in ((0x64E7270, 0x64E7200), (0x64E7200, 0x64E7270)):
            with patch.dict(self.image.slots, {a: self.image.slots[b]}):
                with self.assertRaisesRegex(ValueError, "GOT binding"):
                    V["compare"](self.image, self.compiler)

    def test_callee_and_unwind(self):
        for va in V["FUNCTIONS"]:
            bad = deepcopy(self.compiler)
            bad[hex(va)]["unwind"]["lsda"] = "00"
            with self.subTest(va=va), self.assertRaisesRegex(ValueError, "unwind"):
                V["place"](self.image, va, bad)
        for va in V["WORK"]:
            bad = deepcopy(self.compiler)
            fields = bad[hex(va)]["fields"]
            self.assertEqual(fields[8]["offset"], 0xCA)
            fields[8]["symbol"] = fields[7]["symbol"]
            with self.assertRaisesRegex(ValueError, "placed bytes"):
                V["place"](self.image, va, bad)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-connection-work-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiler.json', 'connection.rs', 'offline.log', 'permit.rs', 'placed.bin', 'records.json', 'shift.json', 'tables.bin', 'verify.py'])
        files = {"README.md", "build.sh", "compiler.json", "connection.rs", "permit.rs", "verify.py",
                 "records.json", "shift.json", "offline.log", "placed.bin", "tables.bin"}
        for line in (P/"MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertIn(name, files)
            files.remove(name)
            self.assertEqual(sha256((P/name).read_bytes()).hexdigest(), digest)
        self.assertFalse(files)
