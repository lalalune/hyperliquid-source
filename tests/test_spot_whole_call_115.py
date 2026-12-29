"""MIT. RE-010-node115-spot-whole-call: node #115 spot placement 0x58fe4d0
(engine 0x5905cf0) replayed whole in tools/x86_115.py against the committed
lines in src/exchange/tests/data/spot_call_115.tsv, which the Rust test
src/exchange/tests/spot_call_115.rs also consumes."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-spot-whole-call"
BINARY = ROOT / "artifacts/node/115/hl-node"
VECTORS = ROOT / "src/exchange/tests/data/spot_call_115.tsv"


def blocks():
    out = {}
    for line in VECTORS.read_text().splitlines():
        if line.startswith("scenario "):
            cur = out.setdefault(line.split()[1], [])
        cur.append(line)
    return out


class SpotPacket(unittest.TestCase):
    def test_manifest_and_log(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-spot-whole-call/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../src/exchange/tests/data/spot_call_115.tsv', '../../../src/exchange/tests/spot_call_115.rs', '../../../tests/test_spot_whole_call_115.py', 'README.md', 'records.json', 'spot_replay.log', 'spot_replay.py'])
        rows = [r.split(None, 1) for r in (PKT / "MANIFEST.sha256").read_text().splitlines() if r.strip()]
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).resolve().read_bytes()).hexdigest(), digest, rel)
        log = (PKT / "spot_replay.log").read_text()
        self.assertIn("sequences 35 operations 168 lines 1980", log)
        self.assertIn("vectors sha256 " + hashlib.sha256(VECTORS.read_bytes()).hexdigest(), log)
        self.assertIn("copy 0x58fabd0: sequences 35 same 35", log)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class SpotReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PKT))
        import spot_replay

        cls.s = spot_replay
        cls.image = spot_replay.x.load_image()
        cls.cases = {c[0]: c for c in spot_replay.scenarios()}
        cls.want = blocks()

    def test_directed_sequences(self):
        for name in ("maker_partial", "sweep_two_levels", "self_trade"):
            _, lines = self.s.run(self.image, self.cases[name])
            self.assertEqual(lines, self.want[name], name)

    def test_inverted_jump_is_seen(self):
        from verify import inverted

        swept = json.loads((PKT / "records.json").read_text())["sweep"]["0x5905cf0"]
        start, end = self.image.fde(0x5905CF0)
        # 0x5905da2 is listed unchanged; a jump in the matching loop is not.
        self.assertIn("0x5905da2", swept["unchanged"])
        seen = False
        for name in self.cases:
            try:
                _, lines = self.s.run(self.image, self.cases[name], inverted(self.image, 0x59060D0))
            except Exception:
                seen = True
                break
            if lines != self.want[name]:
                seen = True
                break
        self.assertTrue(start <= 0x59060D0 < end and seen)


if __name__ == "__main__":
    unittest.main()
