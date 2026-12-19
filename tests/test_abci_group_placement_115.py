"""RE-009, issue #3923. Offline controls for owned-group relocation placement."""
import copy
import importlib.util
import json
import runpy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-group-placement"
spec = importlib.util.spec_from_file_location("group_placement", PACKET / "place.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry


class GroupPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = probe.Target()
        cls.units = probe.archive()
        cls.report, cls.linked = probe.replay(cls.target, cls.units)
        cls.by_start = {u["start"]: u for u in cls.units}
        cls.accepted = [r for r in cls.report["rows"] if r["accepted"]]

    def test_complete_replay_keeps_failures(self):
        self.assertEqual(self.report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(self.linked, (PACKET / "linked.bin").read_bytes())
        s = self.report["summary"]
        self.assertEqual((s["windows"], s["accepted"], s["raw_before"], s["accepted_bytes"]),
                         (61, 35, 6840, 7579))
        for row in self.report["rows"]:
            self.assertNotEqual(row["accepted"], bool(row.get("unresolved") or row.get("mispredicted")))

    def test_own_bytes_do_not_reach_predictions(self):
        for row in self.accepted:
            start, unit = row["start"], self.by_start[row["start"]]
            blank = copy.copy(self.target)
            blank.data = bytearray(self.target.data)
            at = self.target.data.find(self.target.body(start))
            size = row["end"] - start
            self.assertEqual(self.target.data.find(self.target.body(start), at + 1), -1)
            blank.data[at:at + size] = bytes(size)
            self.assertEqual(blank.body(start), bytes(size))
            evidence = probe.Evidence(blank, self.units)
            self.assertEqual(probe.predict(evidence, unit), row["fields"], hex(start))

    def test_every_shifted_destination_and_opcode_fails(self):
        shifts = 0
        for row in self.accepted:
            unit = self.by_start[row["start"]]
            native = self.linked[row["offset"]:row["offset"] + len(unit["body"])]
            for i, p in enumerate(row["fields"]):
                fields = row["fields"].copy()
                fields[i] = dict(p, destination=p["destination"] + 8)
                bad = probe.place(row["start"], unit["body"], fields)
                self.assertNotEqual(bad, native)
                # The old mask accepts the same wrong link.
                self.assertTrue(probe.compare(bad, native, unit["fields"])["relocation_qualified"])
                shifts += 1
            bad = bytearray(unit["body"])
            bad[0] ^= 1
            self.assertFalse(probe.compare(bytes(bad), native, unit["fields"])["relocation_qualified"])
        self.assertEqual(shifts, sum(len(r["fields"]) for r in self.accepted))

    def test_reject_dirty_or_missing_fields(self):
        row = self.accepted[0]
        body = bytearray(self.by_start[row["start"]]["body"])
        body[row["fields"][0]["offset"]] = 1
        with self.assertRaisesRegex(ValueError, "placeholder"):
            probe.place(row["start"], body, row["fields"])
        body = self.by_start[row["start"]]["body"]
        with self.assertRaisesRegex(ValueError, "no prediction"):
            probe.place(row["start"], body, [dict(row["fields"][0], destination=None)])
        partial = probe.place(row["start"], body, row["fields"][1:])
        self.assertNotEqual(partial, self.linked[row["offset"]:row["offset"] + len(body)])

    def test_registry_keeps_ownership_and_prior_candidate(self):
        windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
        # 25590b159b (#3923, RE-009-node115-abci-dependency-copies) later tagged abci windows
        # that copy dependency code with their source's dependency. Count them as placed here.
        copies = runpy.run_path(str(ROOT / "research/work-items/RE-009-node115-abci-dependency-copies/check.py"))
        sources = {copy: source for copy, source, _ in copies["PAIRS"]}
        dependency = 0
        for row in self.accepted:
            w = windows[row["start"]]
            self.assertEqual((w["end"], w["component"]), (row["end"], "abci"))
            self.assertIsNone(w["relocations"])
            self.assertEqual(w["source"]["body_sha256"], row["linked_sha256"])
            self.assertEqual(w["source"]["offset"], row["offset"])
            self.assertEqual(w["prior_candidate"]["source"]["body_sha256"], row["source_sha256"])
            self.assertTrue(w["prior_candidate"]["relocations"])
            if row["start"] in sources and "dependency" in w:
                self.assertEqual(w["dependency"], windows[sources[row["start"]]]["dependency"])
                continue
            dependency += "dependency" in w
        # Library specializations earn no first-party credit.
        later = sum(r["start"] in sources and "dependency" in windows[r["start"]] for r in self.accepted)
        self.assertEqual((dependency, len(self.accepted) - later - dependency), (30, 5 - later))


if __name__ == "__main__":
    unittest.main()
