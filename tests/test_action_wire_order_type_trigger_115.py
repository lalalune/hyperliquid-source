"""#3912. Check the complete Order.t and Trigger ET_REL captures on Linux node #115."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-order-type-trigger"
PRIMARY = {0x25120E0, 0x25125D0, 0x25B9E40, 0x2762A10, 0x27634A0, 0x2762E40, 0x2940140}


class OrderTypeTrigger115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "comparison.json").read_text(encoding='utf-8'))
        cls.source = (PACKET / "bodies.bin").read_bytes()
        cls.live = {r["start"]: r for r in cls.doc["records"] if not r["control"]}

    def test_offline_replay(self):
        # No object reader, compiler, node or visor execution required here.
        with tempfile.TemporaryDirectory() as d:
            main, helper = Path(d) / "main.json", Path(d) / "helper.json"
            proc = subprocess.run([sys.executable, "-B", "-O", str(PACKET / "replay.py"),
                                   "--candidate", str(main), "--helper-candidate", str(helper)],
                                  cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proposals = json.loads(main.read_bytes())["windows"] + json.loads(helper.read_bytes())["windows"]
        self.assertEqual({w["start"] for w in proposals}, PRIMARY)
        self.assertEqual({w["prior_candidate"]["id"] for w in proposals if "prior_candidate" in w},
                         {"node115-xcopy-2762e40", "node115-dcopy-2940140"})
        for window in proposals:
            if "prior_candidate" in window:
                old = window["prior_candidate"]
                for key in ("target", "start", "end", "target_body_sha256"):
                    self.assertEqual(old[key], window[key])
        self.assertIn("flips_rejected 4924", proc.stdout)
        self.assertIn("shifts_rejected 136", proc.stdout)
        self.assertIn("bad_extents_rejected 14", proc.stdout)

    def test_unmodified_compiler_fields(self):
        self.assertEqual(sha256(self.source).hexdigest(), self.doc["source_sha256"])
        self.assertEqual(self.doc["target_sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(self.live), 34)
        raw_count = fixed_count = slots = total = 0
        for va in PRIMARY:
            r = self.live[va]
            a, n = r["source_offset"], r["end"] - va
            body = self.source[a:a+n]
            self.assertEqual(sha256(body).hexdigest(), r["source_body_sha256"])
            self.assertFalse(r["comparison"]["raw_equal"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            for m in r["relocations"]:
                self.assertIn(m["kind"], (2, 4, 9))
                self.assertEqual((m["addend"], m["width"]), (-4, 4))
                self.assertEqual(body[m["offset"]:m["offset"]+4], bytes(4))
            raw_count += r["comparison"]["raw_equal_bytes"]
            fixed_count += r["comparison"]["equal_non_relocation_bytes"]
            total += n
            slots += len(r["relocations"])
        self.assertEqual((total, raw_count, fixed_count, slots), (4924, 4399, 4380, 136))

    def test_order_field_and_distinct_payloads(self):
        for va in (0x25120E0, 0x25125D0):
            r = self.live[va]
            self.assertIn("serde..private..ser..content..SerializeStruct", r["symbol"])
            self.assertEqual(r["destinations"][1:3], [0x6433D50, 0x5F2648])
            self.assertEqual(len(bytes.fromhex(r["unwind"]["lsda"])), 52)
        self.assertEqual(self.live[0x25120E0]["destinations"][7], 0x2762B80)
        self.assertEqual(self.live[0x25125D0]["destinations"][7], 0x27631C0)
        self.assertEqual([r["length"] for r in self.doc["tif"]], [3, 3, 3, 14, 17])
        self.assertIn("serde_core3ser12SerializeMap", self.live[0x25B9E40]["symbol"])
        for va in (0x2762A10, 0x27634A0, 0x2762E40):
            self.assertIn("..Trigger$GT$9serialize", self.live[va]["symbol"])
            self.assertEqual(self.live[va]["destinations"][0], 0x41C57F0)
        self.assertEqual(self.live[0x25947D0]["destinations"][1], 0x2401F40)
        self.assertIn(0x2402170, self.live[0x27634A0]["destinations"])
        self.assertIn(0x2402020, self.live[0x2762E40]["destinations"])

    def test_map_key_and_nested_variant(self):
        r = self.live[0x2940140]
        self.assertIn("rmp_serde..encode..Compound", r["symbol"])
        self.assertEqual([m["offset"] for m in r["relocations"]], [20, 36, 61])
        self.assertEqual(r["edges"][0]["bytes"], "74")
        self.assertEqual(r["destinations"], [0x5FE98E, 0x25E8750, 0x25DB0D0])
        self.assertEqual(r["edges"][2]["local_sha256"], self.live[0x25DB0D0]["source_body_sha256"])
        self.assertIn("OrderTypeWire", self.live[0x25DB0D0]["symbol"])

    def test_retained_nonmatches(self):
        self.assertEqual({(r["profile"], r["start"]):
                          r["comparison"]["non_relocation_difference_offsets"]
                          for r in self.doc["records"] if r["control"]},
                         {("forced", 0x25120E0): [136, 140],
                          ("forced", 0x25125D0): [142, 146],
                          ("ordinary", 0x2763760): [282, 283],
                          ("direct", 0x2940140): [14, 15]})


if __name__ == "__main__":
    unittest.main()
