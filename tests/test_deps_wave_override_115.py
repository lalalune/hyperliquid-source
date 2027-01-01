"""Static #115 fork provenance and compiler comparisons."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-002-node115-deps-wave-override"
m = runpy.run_path(str(P / "replay.py"))


class ConnectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = json.loads((P / "compiler.json").read_bytes())
        cls.code, cls.report = m["replay"](cls.src)

    def test_comparisons(self):
        self.assertEqual(self.code, (P / "placed.bin").read_bytes())
        self.assertEqual(json.loads(json.dumps(self.report, sort_keys=True)), json.loads((P / "comparison.json").read_bytes()))
        rows = self.report["records"]
        self.assertEqual([r["after"]["raw_equal"] for r in rows], [True, True, False, False, False, True])
        self.assertEqual([r["after"]["relocation_bytes"] for r in rows], [0, 0, 24, 36, 36, 0])
        self.assertEqual(len(self.code), 46)
        self.assertEqual(len(self.report["dispatch"]), 51)

    def test_duplicate_and_callback_controls(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        sec = next(s for s in m["sections"](data) if s["name"] == ".text")
        a = m["CALLER"]
        p = sec["offset"] + a - sec["address"]
        for pos in (0x2e7ceb7, 0x2e7d419, 0x2e7c411):
            raw = bytearray(data[p:p+5385])
            raw[pos-a] ^= 1
            with self.assertRaises((ValueError, KeyError)):
                m["check_dispatch"](raw)

    def test_slot_substitution_and_opcode(self):
        a, b = self.report["records"][:2]
        with self.assertRaisesRegex(ValueError, "independent binding"):
            m["bind"](self.src["23"], a["start"], b["binding"])
        src = copy.deepcopy(self.src)
        raw = bytearray.fromhex(src["key"]["body"])
        raw[0] ^= 1
        src["key"]["body"] = raw.hex()
        with self.assertRaisesRegex(ValueError, "callback instruction"):
            m["replay"](src)
