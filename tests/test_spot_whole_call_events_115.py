"""MIT. RE-010-node115-spot-whole-call-events: the event vector of node #115
spot placement 0x58fe4d0 run whole; the committed vectors are consumed by
src/exchange/tests/spot_call_115.rs."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-spot-whole-call-events"
BINARY = ROOT / "artifacts/node/115/hl-node"
VECTORS = ROOT / "src/exchange/tests/data/spot_events_call_115.tsv"


def blocks():
    out = []
    for line in VECTORS.read_text().splitlines():
        if line.startswith("scenario "):
            out.append([])
        out[-1].append(line)
    return out


class EventsPacket(unittest.TestCase):
    def test_manifest_and_log(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-spot-whole-call-events/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../src/exchange/tests/data/spot_events_call_115.tsv', '../../../src/exchange/tests/spot_call_115.rs', '../../../tests/test_spot_whole_call_events_115.py', 'README.md', 'events.log', 'events.py', 'rust.log'])
        rows = [r.split(None, 1) for r in (PKT / "MANIFEST.sha256").read_text().splitlines() if r.strip()]
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).resolve().read_bytes()).hexdigest(), digest, rel)
        log = (PKT / "events.log").read_text()
        self.assertIn("vectors sha256 " + hashlib.sha256(VECTORS.read_bytes()).hexdigest(), log)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class EventsReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PKT))
        import events

        cls.e = events
        cls.image = events.x.load_image()

    def test_sequences_rerun(self):
        s = self.e.s
        want = blocks()
        cases = s.scenarios()
        self.assertEqual(len(cases), len(want))
        for i in (1, 4, 13, 20):
            got = s.run(self.image, cases[i], kind=self.e.Events)[1]
            got[0] += " events"
            self.assertEqual(got, want[i], cases[i][0])


if __name__ == "__main__":
    unittest.main()
