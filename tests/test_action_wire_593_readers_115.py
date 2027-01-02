"""Check #115 sub-builder recipient validators from the action-wire bracket audit."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import runpy
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-593-readers"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "needs node #115")
class SubBuilderChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = sys.path[:]
        try:
            cls.v = runpy.run_path(str(PACKET / "verify.py"))
        finally:
            sys.path[:] = path
        cls.node = cls.v["u"].load_target()
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.code = (PACKET / "bodies.bin").read_bytes()

    def replay(self, doc, code=None):
        with redirect_stdout(io.StringIO()):
            self.v["replay"](self.node, self.code if code is None else code, doc)

    def test_extents_and_ownership(self):
        self.replay(self.doc)
        windows = self.v["candidate"](self.doc)["windows"]
        self.assertEqual([("exchange", 645, 0), ("exchange", 645, 645)],
                         [(w["component"], w["end"] - w["start"], w["source"]["offset"])
                          for w in windows])
        for row in self.doc["records"]:
            comparison = row["comparison"]
            self.assertEqual(comparison["raw_equal_bytes"], 612)
            self.assertEqual(comparison["equal_non_relocation_bytes"], 609)
            self.assertEqual(comparison["relocation_bytes"], 36)
            self.assertEqual(row["source_frame"]["sites"], self.v["SITES"])
            self.assertEqual(row["source_frame"]["filters"], {"1": [-1]})
            self.assertEqual([p["fee_cap"] for p in row["callers"]["paths"]], [1000, 100])
            self.assertEqual(len(row["rotation_control"]["relocations"]), 11)
        with self.assertRaises(ValueError):
            self.replay(self.doc, self.code[:-1])

    def test_every_byte_including_each_operand(self):
        for i, row in enumerate(self.doc["records"]):
            a = row["start"]
            code = self.code[i*645:(i+1)*645]
            target = self.node.body(a, 645)
            fields = row["relocations"]
            for k in range(645):
                mutant = bytearray(target)
                mutant[k] ^= 1
                with self.assertRaises(ValueError, msg=f"{a+k:#x}"):
                    self.v["check_body"](a, code, fields, row["symbols"], mutant)

    def test_reject_redirect_despite_relocation_match(self):
        for row in self.doc["records"]:
            a = row["start"]
            target = bytearray(self.node.body(a, 645))
            wrong = 0x55ff7c0 if a == 0x59352a0 else 0x55ff610
            struct.pack_into("<i", target, 212, wrong - (a+216))
            offset = row["source_offset"]
            code = self.code[offset:offset+645]
            self.assertTrue(self.v["compare"](code, target, row["relocations"])["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "redirected user_known"):
                self.v["check_body"](a, code, row["relocations"], row["symbols"], target)

    def test_wrong_lookup_symbol_and_caller(self):
        d = deepcopy(self.doc)
        x, y = d["records"]
        x["symbols"][3], y["symbols"][3] = y["symbols"][3], x["symbols"][3]
        with self.assertRaisesRegex(ValueError, "lookup digest"):
            self.replay(d)
        d = deepcopy(self.doc)
        d["records"][0]["callers"]["paths"][1]["calls"][0]["to"] = 0x5935530
        with self.assertRaisesRegex(ValueError, "order callers"):
            self.replay(d)

    def test_reject_malformed_records(self):
        for change in [
            lambda d: d.update(component="action-wire"),
            lambda d: d["imports"]["panic"].update(address=0),
            lambda d: d["records"][1].update(source_offset=0),
            lambda d: d["records"][0]["source_frame"].update(cfa=""),
            lambda d: d["records"][0]["source_frame"]["sites"][0].__setitem__(2, 618),
            lambda d: d["records"][0]["source_frame"].update(lsda=""),
            lambda d: d["records"][1]["source_frame"].update(personality=None),
            lambda d: d["records"][1]["relocations"][0].update(offset=88),
            lambda d: d["records"][1]["relocations"][-1].update(kind=4),
            lambda d: d["records"][0]["rotation_control"].update(length=645),
        ]:
            changed = deepcopy(self.doc)
            change(changed)
            with self.assertRaises(ValueError):
                self.replay(changed)

    @classmethod
    def preparation(cls):
        path = sys.path[:]
        try:
            module = runpy.run_path(str(PACKET / "preparation.py"))
        finally:
            sys.path[:] = path
        return module, (PACKET / "prep.bin").read_bytes(), json.loads((PACKET / "preparation.json").read_text(encoding='utf-8'))

    def test_preparation_extents_and_uncredited_callees(self):
        p, data, doc = self.preparation()
        with redirect_stdout(io.StringIO()):
            p["verify"](self.node, data, doc)
        parents, helpers = doc["parents"], doc["helpers"]
        self.assertEqual([2963, 3516, 3516, 2963], [r["source_bytes"] for r in parents])
        self.assertEqual([2935, 3557, 3557, 2935], [r["end"]-r["start"] for r in parents])
        self.assertEqual(142, sum(len(r["relocations"]) for r in parents))
        self.assertEqual(0, sum(r["credited_bytes"] for r in parents + helpers))
        self.assertEqual(867, sum(r["comparison"]["equal_non_relocation_bytes"] for r in helpers))
        for edit in [
            lambda d: d["parents"][0].update(credited_bytes=1),
            lambda d: d["parents"][1]["source_frame"]["sites"][0].__setitem__(2, 3170),
            lambda d: d["parents"][2]["relocations"][0].update(offset=22),
            lambda d: d["parents"][3]["target_frame"].update(personality=None),
            lambda d: d["parents"][0]["data"][0].update(text="TP/SL"),
            lambda d: d["parents"][2]["data"][0]["group_cases"].__setitem__(3, 2630),
            lambda d: d["parents"][2]["validator_path"].update(
                lookup_body=d["parents"][1]["validator_path"]["lookup_body"]),
            lambda d: d["helpers"][2]["symbols"].__setitem__(3, "memcmp_wrong"),
            lambda d: d["helpers"][1].update(cfi="equal"),
            lambda d: d["imports"].update(memcmp=0x64E8130),
        ]:
            changed = deepcopy(doc)
            edit(changed)
            with self.assertRaises(ValueError), redirect_stdout(io.StringIO()):
                p["verify"](self.node, data, changed)

    def test_every_callee_byte(self):
        p, data, doc = self.preparation()
        for r in doc["helpers"]:
            a, off, size = r["start"], r["source_offset"], r["end"]-r["start"]
            raw = data[off:off+size]
            target = self.node.body(a, size)
            for i in range(size):
                changed = bytearray(target)
                changed[i] ^= 1
                with self.assertRaises(ValueError, msg=f"{a+i:#x}"):
                    p["check_helper"](a, raw, changed, r["relocations"], r["symbols"])

    def test_each_preparation_call_and_data_reference(self):
        p, _, doc = self.preparation()
        count = 0
        for r in doc["parents"]:
            a = r["start"]
            target = self.node.body(a, r["end"]-a)
            for family, field in [("direct", 1), ("got", 2), ("data", 3)]:
                for site, _ in r["references"][family]:
                    changed = bytearray(target)
                    changed[site+field] ^= 1
                    with self.assertRaises(ValueError, msg=f"{a+site:#x}"):
                        p["targets"](self.node, a, changed)
                    count += 1
        self.assertEqual(count, 138)
