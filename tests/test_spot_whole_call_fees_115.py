"""MIT. RE-010-node115-spot-whole-call-fees: node #115 spot placement
0x58fe4d0 run whole with nonzero spot fee rates; the committed vectors are
consumed by src/exchange/tests/spot_call_115.rs."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-spot-whole-call-fees"
BINARY = ROOT / "artifacts/node/115/hl-node"
VECTORS = ROOT / "src/exchange/tests/data/spot_fees_call_115.tsv"


def blocks():
    out = []
    for line in VECTORS.read_text().splitlines():
        if line.startswith("scenario "):
            out.append([])
        out[-1].append(line)
    return out


class FeesPacket(unittest.TestCase):
    def test_manifest_and_log(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-spot-whole-call-fees/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../src/exchange/tests/data/spot_fees_call_115.tsv', '../../../src/exchange/tests/spot_call_115.rs', '../../../tests/test_spot_whole_call_fees_115.py', 'README.md', 'fees.log', 'fees.py', 'rust.log'])
        rows = [r.split(None, 1) for r in (PKT / "MANIFEST.sha256").read_text().splitlines() if r.strip()]
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).resolve().read_bytes()).hexdigest(), digest, rel)
        log = (PKT / "fees.log").read_text()
        self.assertIn("sequences 48 lines 1306 differing from the zero-rate run 38", log)
        self.assertIn("vectors sha256 " + hashlib.sha256(VECTORS.read_bytes()).hexdigest(), log)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class FeesReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PKT))
        import fees

        cls.f = fees
        cls.image = fees.x.load_image()

    def test_sequences_rerun_and_zero_rates_differ(self):
        want = blocks()
        cases = list(self.f.cases())
        self.assertEqual(len(cases), len(want))
        for i in (0, 13, 26, 39):
            case, rates = cases[i]
            self.assertEqual(self.f.run(self.image, case, rates)[1], want[i], case[0])
        case, rates = cases[0]
        got = self.f.run(self.image, case, (0.0, 0.0, rates[2]))[1]
        self.assertNotEqual(got[1:], want[0][1:])


if __name__ == "__main__":
    unittest.main()
