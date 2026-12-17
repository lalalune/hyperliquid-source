"""Issue #3923, offline state.rs:340 group boundary comparisons."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from byte_progress import load_registry

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-batch-placement"
spec = importlib.util.spec_from_file_location("batch_placement", PACKET / "verify.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class BatchPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = probe.Target()
        cls.refs, cls.routes = probe.bindings(cls.target)
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.source = (PACKET / "source.bin").read_bytes()

    def test_complete_replay_and_prior_compiler_objects(self):
        actual, linked = probe.reproduce(self.target, self.record["units"], self.source)
        self.assertEqual(self.record, actual)
        self.assertEqual(linked, (PACKET / "linked.bin").read_bytes())
        self.assertEqual(sum(r["unplaced"]["raw_equal_bytes"] for r in actual["records"]), 719)
        self.assertEqual(len(linked), 794)
        registry = load_registry(probe.ROOT)
        for row in actual["records"]:
            start, end = row["start"], row["start"] + row["placed"]["bytes"]
            w, = [w for w in registry["windows"] if w["target"] == "node115"
                  and w["start"] < end and start < w["end"]]
            self.assertEqual((start, end, "abci"), (w["start"], w["end"], w["component"]))
            self.assertIsNone(w["relocations"])
            self.assertEqual(w["source"]["body_sha256"], row["linked_sha256"])
            self.assertEqual(w["source"]["offset"], row["offset"])
            original = w["prior_candidate"]["source"]
            data = (probe.ROOT / original["path"]).read_bytes()
            offset = original["offset"]
            self.assertEqual(probe.sha(data[offset:offset+original["length"]]), row["source_sha256"])

    def test_zeroed_bodies_still_predict_all_fields(self):
        t = copy.copy(self.target)
        t.data = bytearray(t.data)
        for start in probe.STARTS:
            section = t.section(start)
            pos = section["offset"] + start - section["address"]
            size = len(t.body(start))
            t.data[pos:pos+size] = bytes(size)
            self.assertEqual(t.body(start), bytes(size))
        self.assertEqual(probe.bindings(t), (self.refs, self.routes))

    def test_wrong_collector_and_all_masked_field_changes_fail_raw(self):
        for start in probe.STARTS:
            unit = self.record["units"]["live_probe" if start == probe.LIVE else "batch_probe"]
            body = self.source[unit["offset"]:unit["offset"]+unit["length"]]
            fields = unit["relocations"]
            target = self.target.body(start)
            other = next(s for s in probe.SLOW if s != start)
            wrong = dict(self.refs[start], collect=self.refs[other]["collect"])
            self.assertNotEqual(probe.place(start, body, fields, wrong), target)
            for field in fields:
                changed = bytearray(target)
                changed[field["offset"]] ^= 1
                self.assertTrue(probe.compare(body, changed, fields)["relocation_qualified"])
                self.assertNotEqual(probe.place(start, body, fields, self.refs[start]), changed)
            damaged = bytes([body[0] ^ 1]) + body[1:]
            self.assertFalse(probe.compare(damaged, target, fields)["relocation_qualified"])

    def test_reject_bad_extent_and_relocation_shapes(self):
        fields = self.record["units"]["live_probe"]["relocations"]
        body = self.source[:302]
        for data, rows in [(body[:-1], fields), (body, fields[:-1]), (body, fields[::-1]),
                           (body, [dict(fields[0], addend=0), *fields[1:]]),
                           (body, [dict(fields[0], kind=2), *fields[1:]])]:
            with self.assertRaises(ValueError):
                probe.place(probe.LIVE, data, rows, self.refs[probe.LIVE])
