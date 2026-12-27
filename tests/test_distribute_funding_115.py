"""MIT. RE-008-node115-begin-block-distribute-funding: node #115 begin_block
0x54a9c70 run from its entry to the settlement 0x44770f0 with one funding
row at exchange +0x4638; the committed vectors are consumed by
src/exchange/tests/distribute_funding_115.rs."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-begin-block-distribute-funding"
BINARY = ROOT / "artifacts/node/115/hl-node"
VECTORS = ROOT / "src/exchange/tests/data/distribute_funding_115.tsv"
THROUGH = ROOT / "src/exchange/tests/data/distribute_funding_through_115.tsv"
TWO = ROOT / "src/exchange/tests/data/distribute_funding_two_115.tsv"
BTREE = ROOT / "src/exchange/tests/data/distribute_funding_btree_115.tsv"


class DistributePacket(unittest.TestCase):
    def test_manifest_and_log(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-begin-block-distribute-funding/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../src/exchange/tests/data/distribute_funding_115.tsv', '../../../src/exchange/tests/data/distribute_funding_btree_115.tsv', '../../../src/exchange/tests/data/distribute_funding_through_115.tsv', '../../../src/exchange/tests/data/distribute_funding_two_115.tsv', '../../../src/exchange/tests/distribute_funding_115.rs', '../../../tests/test_distribute_funding_115.py', 'README.md', 'btree.log', 'btree.py', 'da.py', 'distribute.log', 'distribute.py', 'rust.log', 'static.sh', 'static.txt', 'two.log', 'two.py'])
        rows = [r.split(None, 1) for r in (PKT / "MANIFEST.sha256").read_text().splitlines() if r.strip()]
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).resolve().read_bytes()).hexdigest(), digest, rel)
        log = (PKT / "distribute.log").read_text()
        self.assertIn("cases 49 with inserts 49 missing keys 31", log)
        self.assertIn("vectors sha256 " + hashlib.sha256(VECTORS.read_bytes()).hexdigest(), log)
        self.assertIn("control 0x54aa0d5 je key found in the excluded set: 2/9", log)
        self.assertIn("through cases 49 settle calls 49 after calls 49 all lengths zero True", log)
        self.assertIn("through vectors sha256 " + hashlib.sha256(THROUGH.read_bytes()).hexdigest(), log)
        two = (PKT / "two.log").read_text()
        self.assertIn("two cases 20 unequal row counts 9 settle calls 34", two)
        self.assertIn("two vectors sha256 " + hashlib.sha256(TWO.read_bytes()).hexdigest(), two)
        bt = (PKT / "btree.log").read_text()
        self.assertIn("btree cases 55 heights 0:43 1:10 2:2 rates and missing keys equal to the ring form 55/55", bt)
        self.assertIn("btree vectors sha256 " + hashlib.sha256(BTREE.read_bytes()).hexdigest(), bt)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class DistributeReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PKT))
        import distribute

        cls.d = distribute
        cls.image = distribute.x.load_image()

    def test_rows_rerun(self):
        lines = VECTORS.read_text().splitlines()
        cases = list(self.d.cases())
        self.assertEqual(len(cases), len(lines))
        for case, want in list(zip(cases, lines))[::7]:
            self.assertEqual(self.d.line(case, *self.d.run(self.image, case)), want)

    def test_through_rerun(self):
        # Cases 1 and 2 run on to 0x54aa9df with the settlement cut.
        lines = THROUGH.read_text().splitlines()
        cases = list(self.d.cases())
        for i in (0, 2):
            got = self.d.through_line(cases[i], self.d.run(self.image, cases[i], through=True))
            self.assertEqual(got, lines[i])

    def test_two_dex_rerun(self):
        # Two dexes with two rows, and one dex with two rows (unpaired row kept).
        import two

        lines = TWO.read_text().splitlines()
        cases = list(two.cases())
        for i in (0, 2):
            self.assertEqual(two.line(cases[i], two.run(self.image, cases[i])), lines[i])

    def test_btree_rerun(self):
        # A height-2 tree (9 keys) and a height-1 tree from the THROUGH cases.
        import btree
        import distribute

        lines = BTREE.read_text().splitlines()
        cases = list(btree.cases())
        picks = [i for i, (_, h) in enumerate(cases) if h == 2][:1] + [i for i, (_, h) in enumerate(cases) if h == 1][:1]
        for i in picks:
            case, h = cases[i]
            self.assertEqual(distribute.through_line(case, btree.run(self.image, case, h)), lines[i])

    def test_inverted_exclusion_jump(self):
        # Case 3: keys 0..2, samples for key 1 only, key 2 excluded. With
        # 0x54aa0d5 inverted the excluded key 2 is reported and key 0 is not.
        sys.path.insert(0, str(ROOT / "research/work-items/RE-006-node115-whole-match-call"))
        from verify import inverted

        case = list(self.d.cases())[3]
        self.assertEqual(self.d.run(self.image, case)[1], [0])
        self.assertEqual(self.d.run(self.image, case, inverted(self.image, 0x54AA0D5))[1], [2])


if __name__ == "__main__":
    unittest.main()
