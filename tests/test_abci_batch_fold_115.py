import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-batch-fold"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-batch-fold-"
FOLD = 0x2706500


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciBatchFold115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target()
        cls.data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        cls.body = (PACKET / "bodies.bin").read_bytes()
        cls.record, = cls.data["records"]
        cls.native = cls.target.body(FOLD)

    def test_body_matches_target_and_rejects_corruption(self):
        r = self.record
        self.assertEqual(sha(self.target.data), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(self.data["target_sha256"], sha(self.target.data))
        self.assertEqual((r["start"], r["end"] - r["start"], len(self.native), len(self.body)), (FOLD, 839, 839, 839))
        self.assertEqual((sha(self.native), sha(self.body)), (r["target_body_sha256"], r["source_body_sha256"]))
        result = byte_progress.compare(self.body, self.native, r["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual((result["equal_non_relocation_bytes"], result["non_relocation_bytes"]), (787, 787))
        masked = {at + i for at, n in ((f["offset"], 4) for f in r["relocations"]) for i in range(n)}
        for at in range(0, len(self.body), 37):
            bad = bytearray(self.body)
            bad[at] ^= 1
            if at not in masked:
                self.assertFalse(byte_progress.compare(bytes(bad), self.native, r["relocations"])["relocation_qualified"], at)

    def test_probe_sources_are_the_recorded_ones(self):
        self.assertEqual({n: sha((PACKET / "probe" / (n + ".rs")).read_bytes()) for n in ("base", "up", "run")}, self.data["source_sha256"])

    def test_every_relocation_destination(self):
        r = self.record
        self.assertEqual([f["offset"] for f in r["links"]], [f["offset"] for f in r["relocations"]])
        reached = {}
        for f, reloc in zip(r["links"], r["relocations"]):
            at = f["offset"]
            va = FOLD + at - reloc["addend"] + int.from_bytes(self.native[at:at + 4], "little", signed=True)
            self.assertEqual(hex(va), f["effective_va"])
            if f["kind"] == 9:
                self.assertEqual(hex(self.target.relative[va]), f["destination"])
            reached.setdefault(f["source_symbol"], set()).add(f.get("destination") or f["effective_va"])
        # The two collects are instances of one function. Their names differ only in the hash, which is not recorded.
        pairs = [v for v in reached.values() if len(v) > 1]
        self.assertEqual(pairs, [{"0x231b9c0", "0x231b820"}])
        self.assertEqual(len({v for s in reached.values() for v in s}), len(reached) + 1)

    def test_called_once_by_the_compact_runner(self):
        self.assertEqual(self.record["direct_callers"], ["0x22ed710"])

    def test_controls_are_rejected(self):
        self.assertEqual([c["control"] for c in self.data["controls"]],
                         ["status without a shared owner", "address not borrowed later", "partition kept in a variable",
                          "sort made in the runner crate", "refused batch keeps its flag"])
        self.assertTrue(all(839 not in c["body_bytes"] for c in self.data["controls"]))

    def test_window_is_disjoint_and_first_party(self):
        windows = byte_progress.load_registry(REPO)["windows"]
        mine, = [w for w in windows if w["id"].startswith(PREFIX)]
        self.assertEqual((mine["start"], mine["end"], mine["component"]), (FOLD, FOLD + 839, "abci"))
        self.assertNotIn("dependency", mine)
        over = [w["id"] for w in windows if w["target"] == "node115" and w["start"] < mine["end"] and w["end"] > FOLD]
        self.assertEqual(over, [mine["id"]])


if __name__ == "__main__":
    unittest.main()
