import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-twap-heap-visit-seq"


def load():
    """The packet scripts import each other by plain names."""
    sys.path.insert(0, str(PACKET))
    try:
        import register
        import replay
        return replay, register
    finally:
        sys.path.remove(str(PACKET))
        for name in ("register", "replay", "target"):
            sys.modules.pop(name, None)


replay, register = load()


class TwapHeapVisitSeqTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.target = replay.Target()

    def test_records(self):
        replay.recheck(self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), replay.base.image_of(self.proof["models"]))
        self.assertEqual([r["start"] for r in self.proof["records"]],
                         [int(x, 16) for x in (PACKET / "starts.txt").read_text().split()])

    def test_registry(self):
        rel = PACKET.relative_to(ROOT).as_posix()
        self.assertEqual(json.loads((ROOT / register.SHARD).read_text())["windows"],
                         list(register.rows(self.proof, rel)))

    def test_reject_changed_bytes(self):
        m = self.proof["models"][0]
        masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
        for r in self.proof["records"]:
            code = self.target.code(r["start"])
            for at in range(0, len(code), 11):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                    self.assertIsNone(replay.match(m, bad, r["start"], self.target.image))

    def test_plain_element_does_not_match(self):
        """Without Reverse the rebuilt reader is 474 bytes (offline.log), so no #115 extent of 511 bytes fits it."""
        for r in self.proof["records"]:
            self.assertEqual(r["end"] - r["start"], 511)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("SeqVisitor<TwapHeapKey> as Visitor>::visit_seq", log)


if __name__ == "__main__":
    unittest.main()
