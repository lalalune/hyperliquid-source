"""Node #115 daily-to-hourly replacement, file checks and unwind order."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-daily-liner/hourly"


class HourlySwitch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        saved = sys.path[:]
        try:
            cls.v = runpy.run_path(str(PACKET / "verify.py"))
            cls.vm = sys.modules["trace_switch"].Switch
        finally:
            sys.path[:] = saved
        cls.im = cls.v["load_image"]()
        sections = cls.v["sections"](cls.im.blob)
        fde, = [f for f in cls.v["eh_frame_records"](cls.im.blob, sections)[1]
                if f["start"] == 0x1546000]
        cls.sites = cls.v["parse_lsda"](cls.im.blob, sections, fde)

    def test_replay_and_extent(self):
        log = subprocess.check_output([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT)
        self.assertEqual(log, (PACKET / "offline.log").read_bytes())
        self.assertIn(b"446 and 533 vs 530", log)
        self.assertIn(b"initializer 2448 vs 2364", log)
        self.assertEqual(self.doc["controls"], {"fixed": 771, "redirected": 112})
        self.assertEqual(self.doc["comparison"]["raw_equal_bytes"], 778)
        shard = ROOT / "research/byte-windows/foundation-daily-hourly.json"
        row, = json.loads(shard.read_bytes())["windows"]
        self.assertEqual((row["start"], row["end"]), (0x1546000, 0x1546373))
        proof = ROOT / "research/work-items/RE-009-i3910-liner35"
        prior = json.loads((proof / "prior.json").read_bytes())[1]["row"]
        self.assertEqual(row["prior_candidate"], prior)
        self.assertEqual(prior["source"]["body_sha256"], self.doc["source_body_sha256"])
        digest = "7483d92207c95dd05a7eeff7b5199b3c72f5d390ebd83900eb954006f9019059"
        self.assertEqual(row["target_body_sha256"], digest)
        self.assertNotIn("relocations", row)
        self.assertEqual(row["source"], {
            "path": "research/work-items/RE-009-i3910-liner35/placed.bin",
            "encoding": "binary", "offset": 874, "length": 883, "body_sha256": digest,
        })
        placed = (proof / "placed.bin").read_bytes()[874:1757]
        self.assertEqual(sha256(placed).hexdigest(), digest)
        self.assertEqual(len(bytes.fromhex(self.doc["unit"]["source"])), 868)
        self.assertEqual(len(bytes.fromhex(self.doc["predicate"]["source"])), 915)

    def test_existing_removal_window(self):
        proof = self.doc["removal"]
        self.assertEqual(self.doc["removal_score"]["equal_non_relocation_bytes"], 422)
        self.assertEqual(len(proof["relocations"]), 27)
        self.assertEqual(len(bytes.fromhex(proof["lsda"])), 48)
        self.assertEqual(self.doc["local_score"]["non_relocation_difference_offsets"], [358, 370, 507])
        verify = self.v["unlink_check"].verify
        secs = self.v["sections"](self.im.blob)
        fde, = [f for f in self.v["eh_frame_records"](self.im.blob, secs)[1]
                if f["start"] == 0x1502B80]
        sites = self.v["parse_lsda"](self.im.blob, secs, fde)
        for field in [123, 197, 408, 442, 464, 471, 478]:
            bad = copy.deepcopy(proof)
            if field in (197, 442, 464):
                entry, = [x for x in bad["relocations"] if x["offset"] == field]
                entry["addend"] += 1
            elif field == 408:
                helper, = [h for h in bad["helpers"] if h["address"] == 0x5CAD750]
                helper["source"] = "90" + helper["source"][2:]
            else:
                entry, = [x for x in bad["material"] if x["offset"] == field]
                if field == 471:
                    entry["references"][1][0] -= 8
                else:
                    entry["literal"] = "00" + entry["literal"][2:]
            with self.subTest(offset=field), self.assertRaises(ValueError):
                verify(self.im, bad, self.v["op"], fde, sites)

    def test_replacement_cleanup(self):
        rows = self.doc["behavior"]["cases"]
        events = {r["fault"]: r["events"] for r in rows if r["fault"]}
        self.assertEqual(events["prepare"][-5:], ["free-path", "old", "free-dir", "release", "resume"])
        self.assertEqual(events["old"][-5:], ["free-path", "new", "free-dir", "release", "resume"])
        self.assertEqual(events["double"][-3:], ["free-path", "new", "abort"])
        for r in rows:
            if r["kind"] == "denied":
                self.assertEqual(r["events"][-8:], ["err", "unwrap", "error-drop", "free-path",
                                                    "new", "free-dir", "release", "resume"])
            if r["size"] or r["kind"] in ("missing", "stat-error"):
                self.assertNotIn("recheck", r["events"])

    def test_unlink_returns_initial_presence(self):
        rows = [r for r in self.doc["behavior"]["cases"] if r["kind"] in ("race", "gone")]
        self.assertEqual(len(rows), 5)
        for r in rows:
            events = r["events"]
            self.assertEqual(events[-3:], ["false" if r["kind"] == "race" else "true",
                                           "move", "free-path"])
            if r["kind"] == "gone":
                self.assertEqual("unlink" in events, r["directory_length"] == 374)
                self.assertEqual("long" in events, r["directory_length"] == 375)
                self.assertEqual("once" in events, r["cold"])

    def test_mutated_unlink_threshold_and_result(self):
        for addr, orig, altered, message in ((0x1502BBB, 127, 126, "events"),
                                             (0x1502D01, 0, 1, "initial presence flag")):
            vm = self.vm(self.im, self.sites)
            self.assertEqual(vm.read_code(addr, 1)[0], orig)
            vm.patches[addr] = altered
            with self.assertRaisesRegex(ValueError, message):
                vm.case(n=374)

    def test_vtable_location_and_literal_corruption(self):
        for offset, key in ((677, "methods"), (684, "location"), (275, "bytes")):
            bad = copy.deepcopy(self.doc["bindings"])
            row, = [r for r in bad if r["offset"] == offset]
            if key == "methods":
                row[key][1][1] += 1
            elif key == "location":
                row[key]["line"] += 1
            else:
                row[key] = "01" + row[key][2:]
            with self.assertRaises(ValueError):
                self.v["check_material"](self.im, bad)
