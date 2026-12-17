"""Offline checks for RE-015-node115-constants-serde-json-residual-pair (#3909)."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-constants-serde-json-residual-pair"
NODE = ROOT / "artifacts/node/115/hl-node"


def _verify():
    spec = importlib.util.spec_from_file_location("re015_sj_pair_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class ConstantsSerdeJsonResidualPair115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _verify()
        cls.rec = json.loads((PACKET / "records.json").read_text())
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.v.Img(NODE)

    def test_committed_bodies_recheck(self):
        s = self.v.check_committed()
        self.assertEqual(s["relocation_qualified_windows_rechecked"], 41)
        self.assertEqual((s["cgu_fdes"], s["cgu_fdes_relocation_qualified"]), (40, 40))
        self.assertEqual((s["cgu_bytes"], s["cgu_bytes_relocation_qualified"]), (23050, 23050))
        self.assertTrue(s["one_to_one"])

    def test_cgu_covers_every_node_fde_in_span(self):
        lo, hi = self.v.CGU
        starts = sorted(x for x in self.node.fdes if lo <= x < hi)
        got = sorted(int(r["node_va"], 16) for r in self.rec["records"] if lo <= int(r["node_va"], 16) < hi)
        self.assertEqual(starts, got)

    def test_residual_pair_calls_out_of_line_position_of_index(self):
        by = {r["node_va"]: r for r in self.rec["records"]}
        for va in ("0x1775ee0", "0x1776c20"):
            self.assertIn("0x5c56920", [f[1] for f in by[va]["fields"]])
        self.assertEqual(by["0x5c56920"]["status"], "relocation_qualified")

    def test_location_records_agree_on_line_and_column(self):
        locs = self.rec["locations"]
        self.assertEqual(len(locs), 21)
        self.assertTrue(all(x["line_col_and_file_name_equal"] for x in locs))
        vendored = [x for x in locs if "z_vendor/serde_json" in x["node"][0]]
        self.assertEqual(len(vendored), 16)

    def test_corruption_controls(self):
        """A flipped non-masked byte and a displaced field destination are both rejected."""
        r = next(x for x in self.rec["records"] if x["node_va"] == "0x1775ee0")
        body = bytearray(self.blob[r["body_offset"]: r["body_offset"] + r["size"]])
        code = self.node.read(0x1775EE0, r["size"])
        mask = {k + i for k, _, _ in r["fields"] for i in range(4)}
        k = next(i for i in range(len(body)) if i not in mask)
        body[k] ^= 1
        self.assertIsNone(self.v.compare(code, 0x1775EE0, bytes(body), 0x1775EE0))
        ends = [(i.address, i.address + i.size) for i in self.v.CS.disasm(code, 0x1775EE0)]
        for off, nd, _ in r["fields"]:
            end = next(y for x, y in ends if x <= 0x1775EE0 + off < y)
            disp = int.from_bytes(code[off:off + 4], "little", signed=True)
            self.assertEqual(end + disp, int(nd, 16))
            self.assertNotEqual(end + disp, int(nd, 16) + 8)


if __name__ == "__main__":
    unittest.main()
