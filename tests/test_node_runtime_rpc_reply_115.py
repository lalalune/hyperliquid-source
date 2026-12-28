"""RE-012 #3927. Paired gossip reply interpretation and corruption controls."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3927-rpc-reply"
V = runpy.run_path(str(HERE / "verify.py"))
ENTRY, MODEL = V["ENTRY"], V["MODEL"]


class ReplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["X"].load_image()
        cls.record = json.loads((HERE / "records.json").read_bytes())
        start, end = cls.image.exact_fde(ENTRY)
        cls.target = bytes(V["X"].Machine(cls.image).read_code(start, end-start))
        cls.model = bytes.fromhex(cls.record["model_body"])

    def test_boundaries_and_relocations(self):
        r = self.record
        self.assertEqual(r["target_sha256"], V["X"].SHA256)
        for path, expected in r["sources"].items():
            self.assertEqual(sha256((ROOT / path).read_bytes()).hexdigest(), expected)
        self.assertEqual(sha256(self.target).hexdigest(), r["target_body_sha256"])
        self.assertEqual([len(self.target), len(self.model)], [1729, 1738])
        self.assertNotEqual(*r["frames"])
        raw = bytearray.fromhex(r["compiler"]["body"])
        self.assertEqual(sum(x == y for x, y in zip(self.target, raw)), r["raw_equal"])
        for addr, code, key in ((ENTRY, self.target, "target_fields"), (MODEL, self.model, "model_fields")):
            fields, sizes = V["decode"](addr, code)
            self.assertEqual(fields, r[key])
            self.assertEqual((len(fields), len(sizes)), (19, 410))
        for offset, _, dest in r["model_fields"]:
            self.assertEqual(raw[offset:offset+4], bytes(4))
            raw[offset:offset+4] = (dest-MODEL-offset-4).to_bytes(4, "little", signed=True)
        self.assertEqual(raw, self.model)

    def test_all_schedules(self):
        saved = self.record
        result, rows = V["replay"](self.image, self.target, self.model, saved["frames"])
        self.assertEqual(result, saved["replay"])
        self.assertEqual(rows, (HERE / "cases.jsonl").read_bytes())
        self.assertEqual(sha256(rows).hexdigest(), saved["traces_sha256"])
        self.assertEqual(result["normal"]["cases"], 928)
        self.assertEqual(len(result["faults"]), 30)
        self.assertEqual(sum(row[3][0] == "abort" for row in result["faults"]), 10)

    def test_target_boundaries_change_when_mutated(self):
        # Change the exact localhost octet, largest span, budget, either
        # inclusive comparison, and the choice of a timeout certificate.
        for off, old, new, case in (
                (0x59, 0x7f, 0x7e, {}),
                (0x11a, 99, 98, dict(begin=11, end=110, upper=110)),
                (0x272, 0x10, 0x11, {}),
                (0x59c, 0x76, 0x72, dict(begin=10)),
                (0x5a6, 0x76, 0x72, {}),
                (0x593, 0x44, 0x45, dict(parent=1))):
            with self.subTest(offset=hex(off)):
                self.assertEqual(self.target[off], old)
                changed = V["Reply"](self.image, ENTRY, self.target, {ENTRY+off: new})
                probe = V["Reply"](self.image, MODEL, self.model)
                self.assertNotEqual(changed.reply(**case), probe.reply(**case))

    def test_missing_unwind_region(self):
        sites = self.record["frames"][0]["sites"]
        broken = [s for s in sites if s[2] != 0x694]
        machine = V["Cleanup"](self.image, ENTRY, self.target, broken)
        with self.assertRaises(ValueError):
            machine.fault(V["SLOTS"]["now"][1], 3, False)
