"""Static #115 RE-005 upper inventory, relocation and unwind controls."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-ser-b-upper-codecs"
V = runpy.run_path(str(PACKET / "verify.py"))


class UpperCodecs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((PACKET / "records.json").read_text())
        cls.t = V["UW"]["Target"]((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.slots = V["dynamic"](cls.t)

    def test_inventory_and_comparisons(self):
        actual = V["generate"](self.t, self.data["probe"])
        expected = self.data.copy()
        owners = expected.pop("registry_snapshot")
        self.assertEqual(actual, expected)
        rows = actual["inventory"]
        self.assertEqual(len(rows), 153)
        self.assertTrue(all(int(a, 16) >= 0x4000000 for a in rows))
        self.assertEqual(set(rows) - owners.keys(), {hex(a) for a in V["ROLES"]})
        self.assertEqual(sum(r[0] == "serialization" for r in owners.values()), 122)
        self.assertEqual(owners["0x5821540"][2], "placement packet")
        self.assertEqual(sum(r[2] == "twin" for r in owners.values()), 9)
        self.assertEqual(sum(bool(r["unwind_source"]) for r in rows.values()), 122)
        frame, word = actual["comparisons"]
        self.assertEqual(frame["non_relocation_differences"], list(range(229, 249)))
        self.assertEqual(word["non_relocation_differences"], [])
        self.assertFalse(actual["credit"])
        self.assertIsNone(actual["total_function_windows"])

    def test_reject_bad_operands(self):
        for i, bad in [(1, "u32=0"), (2, "other_decoder"), (9, "_Unwind_RaiseException")]:
            p = copy.deepcopy(self.data["probe"]["selector"])
            p["fields"][i][2] = bad
            with self.subTest(field=i), self.assertRaisesRegex(ValueError, "wrong symbol"):
                V["compare"](self.t, self.slots, V["FRAME"], p)
        slots = self.slots.copy()
        slots[0x64DF480] = slots[0x64DF4A0]
        with self.assertRaisesRegex(ValueError, "wrong GOT"):
            V["compare"](self.t, slots, V["FRAME"], self.data["probe"]["selector"])

    def test_reject_corrupt_frame(self):
        for key in ("program", "lsda", "cie"):
            p = copy.deepcopy(self.data["probe"]["selector"])
            p["unwind"][key] = "00" + p["unwind"][key][2:]
            with self.subTest(key=key), self.assertRaises(ValueError):
                V["compare"](self.t, self.slots, V["FRAME"], p)
        p = copy.deepcopy(self.data["probe"]["selector"])
        p["body"] = p["body"][:-2]
        with self.assertRaisesRegex(ValueError, "extent"):
            V["compare"](self.t, self.slots, V["FRAME"], p)

    def test_reject_placed_and_non_relocation_bytes(self):
        for pos, reason in [(203, "placed"), (0, "instruction drift")]:
            p = copy.deepcopy(self.data["probe"]["word"])
            body = bytearray.fromhex(p["body"])
            body[pos] ^= 1
            p["body"] = body.hex()
            with self.subTest(offset=pos), self.assertRaisesRegex(ValueError, reason):
                V["compare"](self.t, self.slots, V["WORD"], p)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-ser-b-upper-codecs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertTrue(lines)
        for line in lines:
            sha, name = line.split("  ", 1)
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), name)
