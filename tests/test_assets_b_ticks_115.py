"""Offline controls for two distinct #115 relative-price paths."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import tomllib
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-004-i3908-b-ticks"
SPEC = spec_from_file_location("upper_ticks", PACKET / "verify.py")
proof = module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class UpperTicks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.bundle = (PACKET / "bodies.bin").read_bytes()

    def test_static_replay(self):
        proof.check()
        self.assertFalse(self.saved["identity"])
        rows = proof.windows(self.saved)["windows"]
        self.assertEqual([r["source"]["length"] for r in rows], [507, 672])
        self.assertNotEqual(rows[0]["source"]["offset"], rows[1]["source"]["offset"])
        self.assertNotEqual(rows[0]["source"]["body_sha256"], rows[1]["source"]["body_sha256"])

    def compare_spot(self, code, row):
        target = proof.Image(proof.NODE).read(proof.PLAN["spot_divisor"][0], 672)
        proof.compare("spot_divisor", code, target,
                      row, self.saved["node"]["spot_divisor"])

    def test_local_dependency_lock(self):
        lock = tomllib.loads((PACKET / "Cargo.lock").read_text(encoding='utf-8'))
        self.assertTrue(all("source" not in p for p in lock["package"]))
        allocator, = (p for p in lock["package"] if p["name"] == "tikv-jemallocator")
        self.assertEqual(allocator["version"], "0.6.0")

    def test_displacements_opcodes_and_extent(self):
        start = self.saved["results"]["spot_divisor"]["bundle_offset"]
        code = self.bundle[start:start+672]
        row = deepcopy(self.saved["linked"]["spot_divisor"])
        with self.assertRaisesRegex(ValueError, "extent"):
            self.compare_spot(code[:-1], row)
        for ref in row["refs"]:
            changed = bytearray(code)
            changed[ref["offset"]] ^= 1
            with self.assertRaisesRegex(ValueError, "displacement"):
                self.compare_spot(changed, row)
        changed = bytearray(code)
        changed[0] ^= 1
        row["sha256"] = proof.sha(changed)
        with self.assertRaisesRegex(ValueError, "instruction mismatch"):
            self.compare_spot(changed, row)

    def test_altered_round_literal(self):
        row = deepcopy(self.saved["linked"]["round"])
        row["refs"][1]["literal"] = "00" * 16
        with self.assertRaisesRegex(ValueError, "literal"):
            proof.compare("round", self.bundle[-113:], self.bundle[-113:], row,
                          self.saved["node"]["round"])

    def test_wrong_divisor(self):
        linked = deepcopy(self.saved["linked"])
        linked["spot_relative"]["refs"][-1]["callee"] = linked["perp_divisor"]["start"]
        with self.assertRaisesRegex(ValueError, "child binding"):
            proof.measure(self.bundle, linked)

    def test_fixed_tick_slot_cannot_call_unwrap(self):
        image = proof.Image(proof.NODE)
        symbols = {k: v[:2] for k, v in {**proof.PLAN, **proof.HELPERS}.items()}
        image.pointers[0x64e6a78] = image.pointers[0x64df830]
        with self.assertRaisesRegex(ValueError, "fixed_step destination"):
            proof.resolve(image, symbols)
