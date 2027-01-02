import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-bytes-visit-seq-perpmeta"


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


class BytesVisitSeqPerpMetaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.target = replay.Target()
        cls.cases = {r["model"]: r for r in cls.proof["records"]}.values()

    def test_records(self):
        replay.recheck(self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), replay.base.image_of(self.proof["models"]))

    def test_registry(self):
        owners = json.loads((PACKET / "owners.json").read_text(encoding='utf-8'))
        rel = PACKET.relative_to(ROOT).as_posix()
        live_wins = json.loads((ROOT / register.SHARD).read_text(encoding='utf-8'))["windows"]
        exp_wins = list(register.rows(self.proof, owners, rel))
        self.assertEqual(len(live_wins), len(exp_wins))
        for lw, ew in zip(live_wins, exp_wins):
            self.assertEqual((lw["start"], lw["end"], lw["target_body_sha256"]), (ew["start"], ew["end"], ew["target_body_sha256"]))
            cur = lw
            while cur.get("evidence") != ew["evidence"] and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, ew)

    def test_reject_changed_bytes(self):
        for r in self.cases:
            m, code = self.proof["models"][r["model"]], self.target.code(r["start"])
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            for at in range(0, len(code), 13):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                    self.assertIsNone(replay.match(m, bad, r["start"], self.target.image))

    def test_reject_another_type_name(self):
        """The same code with the name of another struct is not accepted."""
        changed = 0
        for r in self.cases:
            m = json.loads(json.dumps(self.proof["models"][r["model"]]))
            for f in m["fields"]:
                for w in f.get("words", ()):
                    if bytes.fromhex(w.get("bytes", "")).startswith(b"struct "):
                        w["bytes"] = (b"struct X" + bytes.fromhex(w["bytes"])[8:]).hex()
                        changed += 1
            stated = r["basis"]["kind"] == "own text"
            self.assertEqual(replay.match(m, self.target.code(r["start"]), r["start"], self.target.image) is None, stated)
        self.assertGreater(changed, 0)


if __name__ == "__main__":
    unittest.main()
