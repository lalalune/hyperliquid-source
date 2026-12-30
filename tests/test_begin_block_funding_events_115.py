"""MIT. RE-008-node115-begin-block-funding-events: node #115 0x51fc8f0 run
whole on synthetic payment records; the committed vectors are consumed by
src/exchange/tests/funding_events_115.rs."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-begin-block-funding-events"
BINARY = ROOT / "artifacts/node/115/hl-node"
VECTORS = ROOT / "src/exchange/tests/data/funding_events_115.tsv"


class FundingEventsPacket(unittest.TestCase):
    def test_manifest_and_log(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-begin-block-funding-events/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../src/exchange/src/funding_events.rs', '../../../src/exchange/tests/data/funding_events_115.tsv', '../../../src/exchange/tests/funding_events_115.rs', '../../../tests/test_begin_block_funding_events_115.py', 'README.md', 'events.log', 'events.py', 'rust.log'])
        rows = [r.split(None, 1) for r in (PKT / "MANIFEST.sha256").read_text().splitlines() if r.strip()]
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).resolve().read_bytes()).hexdigest(), digest, rel)
        log = (PKT / "events.log").read_text()
        self.assertIn("cases 50 rows 76 results none:6 panic:10 tag:34", log)
        self.assertIn("vectors sha256 " + hashlib.sha256(VECTORS.read_bytes()).hexdigest(), log)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class FundingEventsReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PKT))
        import events

        cls.e = events
        cls.image = events.x.load_image()

    def test_cases_rerun(self):
        lines = VECTORS.read_text().splitlines()
        cases = list(self.e.cases())
        self.assertEqual(len(cases), len(lines))
        for i in range(0, len(cases), 5):
            c = cases[i]
            self.assertEqual(self.e.line(c, self.e.out(*self.e.run(self.image, c), c)), lines[i])

    def test_inverted_sink_jump(self):
        # Case 2 has no sink; with 0x51fc977 inverted the target sends an event.
        sys.path.insert(0, str(ROOT / "research/work-items/RE-006-node115-whole-match-call"))
        from verify import inverted

        c = list(self.e.cases())[2]
        self.assertTrue(self.e.line(c, self.e.out(*self.e.run(self.image, c), c)).endswith("=> none freed"))
        got = self.e.line(c, self.e.out(*self.e.run(self.image, c, inverted(self.image, 0x51FC977)), c))
        self.assertIn("=> tag 5 ", got)


if __name__ == "__main__":
    unittest.main()
