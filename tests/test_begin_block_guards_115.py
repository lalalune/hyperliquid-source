"""MIT. RE-008-node115-begin-block-funding-guards: node #115 begin_block
0x54a9c70 run from its entry until distribute_funding or
update_funding_rates decides; the committed vectors are consumed by
src/exchange/tests/begin_block_guards_115.rs."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-begin-block-funding-guards"
BINARY = ROOT / "artifacts/node/115/hl-node"
VECTORS = ROOT / "src/exchange/tests/data/begin_block_guards_115.tsv"


class GuardPacket(unittest.TestCase):
    def test_manifest_and_log(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-begin-block-funding-guards/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../src/exchange/tests/begin_block_guards_115.rs', '../../../src/exchange/tests/data/begin_block_guards_115.tsv', '../../../tests/test_begin_block_guards_115.py', 'README.md', 'guards.log', 'guards.py'])
        rows = [r.split(None, 1) for r in (PKT / "MANIFEST.sha256").read_text().splitlines() if r.strip()]
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).resolve().read_bytes()).hexdigest(), digest, rel)
        log = (PKT / "guards.log").read_text()
        self.assertIn("cases 294 runs 190 skips 104", log)
        self.assertIn("vectors sha256 " + hashlib.sha256(VECTORS.read_bytes()).hexdigest(), log)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class GuardReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PKT))
        import guards

        cls.g = guards
        cls.image = guards.x.load_image()

    def test_rows_rerun(self):
        lines = VECTORS.read_text().splitlines()
        for line in lines[::29]:
            phase, date, sec, ns, period, last, ran, after = line.split()
            got = self.g.decide(self.image, phase, int(date, 16), int(sec), int(ns), int(period), int(last))
            self.assertEqual(got, (int(ran), int(after)), line)

    def test_inverted_guard_jump(self):
        # 0x54a9ed9 jbe 0x54aa9df skips distribute_funding; inverted, a
        # bucket that advances is skipped and the stored bucket still moves.
        g = self.g
        at = 0x54A9ED9
        self.assertEqual(self.image.blob[self.image.offset(at):self.image.offset(at) + 2], b"\x0f\x86")
        args = ("distribute_funding", 0xFD0016, 43200, 500_000_000, 1000, 0)
        self.assertEqual(g.decide(self.image, *args), (1, 1704110400))
        sys.path.insert(0, str(ROOT / "research/work-items/RE-006-node115-whole-match-call"))
        from verify import inverted

        class Inverted(g.Begin):
            def __init__(w, image, stops):
                g.copy_replay.Copy.__init__(w, image, inverted(image, at))
                w.stops = stops
                w.slots[g.CLOCK_SLOT] = w.clock_gettime

        saved, g.Begin = g.Begin, Inverted
        try:
            self.assertEqual(g.decide(self.image, *args), (0, 1704110400))
        finally:
            g.Begin = saved


if __name__ == "__main__":
    unittest.main()
