"""Offline checks for RE-015-node115-constants-cgu-data-identity (#3909)."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-constants-cgu-data-identity"
NODE = ROOT / "artifacts/node/115/hl-node"


def _verify():
    spec = importlib.util.spec_from_file_location("re015_cgu_data_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class ConstantsCguDataIdentity115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _verify()
        cls.rec = json.loads((PACKET / "records.json").read_text())
        cls.blob = (PACKET / "ours-data.bin").read_bytes()

    def test_committed_blocks_recheck(self):
        s = self.v.check_committed()
        self.assertEqual(s["bytes_rechecked"], 3984)
        self.assertEqual((s["data_bytes"], s["data_bytes_accounted"], s["data_mismatches"]), (3984, 3984, 0))
        self.assertEqual(s["jump_table"] + s["raw"] + s["reloc_pair"] + s["reloc_equivalent_body"]
                         + s["reloc_string_equal"], 3984)
        self.assertEqual(s["cgu_fdes_relocation_qualified"], "40/40")
        self.assertEqual(s["location_records_node_path_differs"], 0)
        self.assertTrue(s["code_one_to_one"])

    def test_guard_location_and_once_vtable_in_place(self):
        slots = dict((x["node_va"], x) for x in self.rec["blocks"]["relro_cgu"]["slots"])
        self.assertEqual(slots["0x6411208"]["kind"], "reloc_string_equal")
        self.assertEqual(slots["0x6411238"]["kind"], "reloc_equivalent_body")
        self.assertEqual(slots["0x6411240"]["kind"], "reloc_equivalent_body")
        self.assertEqual(slots["0x64112b0"]["kind"], "reloc_pair")

    def test_flipped_byte_is_rejected(self):
        bad = bytearray(self.blob)
        bad[0x481F69 - 0x481928] ^= 1
        with self.assertRaises(AssertionError):
            self.v.check_committed(self.rec, bytes(bad))

    def test_shifted_jump_table_target_is_rejected(self):
        rec = json.loads(json.dumps(self.rec, sort_keys=True))
        slot = next(x for x in rec["blocks"]["rodata_cgu"]["slots"] if x["kind"] == "jump_table")
        slot["node_target"] = hex(int(slot["node_target"], 16) + 8)
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec, self.blob)

    def test_wrong_string_digest_is_rejected(self):
        rec = json.loads(json.dumps(self.rec, sort_keys=True))
        slot = next(x for x in rec["blocks"]["relro_cgu"]["slots"] if x["kind"] == "reloc_string_equal")
        slot["sha256"] = "0" * 64
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec, self.blob)

    def test_controls_log_shows_counterexamples(self):
        rows = [json.loads(l) for l in (PACKET / "controls.log").read_text().splitlines() if l.startswith("{")]
        self.assertEqual([r["data_mismatches"] for r in rows], [119, 22, 0])


if __name__ == "__main__":
    unittest.main()
