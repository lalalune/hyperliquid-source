"""RE-012 #3927. Compare stake history copies with node #115 offline."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-stake-history-clone"
V = runpy.run_path(str(PACKET / "verify.py"))


class StakeHistoryClone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["x"].load_image()

    def test_history_inserts_and_duplicates(self):
        records, cases = V["measure"](self.image)
        self.assertEqual(records, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(cases, [json.loads(line) for line in
                                 (PACKET / "cases.jsonl").read_bytes().splitlines()])
        self.assertEqual(len(cases), 372)
        self.assertEqual(sum(head + n > cap for cap, head, n, *_ in cases), 129)
        self.assertEqual(sum(n == 0 for _, _, n, *_ in cases), 60)

    def test_wrapped_allocations_and_releases(self):
        trace = V["Trace"](self.image)
        trace.project(5, 4, 3, 1)
        self.assertEqual([n for _, n in trace.allocations], [96, 232, 96, 232])
        self.assertEqual(trace.releases, trace.allocations[2:])
        trace.project(5, 4, 0, 0)
        self.assertEqual((trace.allocations, trace.releases), ([], []))

    def test_corruption(self):
        for pc, original, changed, reason in (
            (0x582E861, 24, 0, "retained descriptor"),  # read capacity as length
            (0x582E8E4, 16, 24, "live row"),  # read length as head
            (0x582EC14, 0, 32, "live row"),  # take the next wrapped weight
            (0x521B732, 16, 12, "set leaf"),  # shift the last four key bytes
            (0x5B24EDE, 5, 4, "sized release"),  # halve the free size
        ):
            with self.subTest(pc=hex(pc)):
                self.assertEqual(self.image.blob[self.image.offset(pc)], original)
                trace = V["Trace"](self.image, {pc: changed})
                with self.assertRaisesRegex(ValueError, reason):
                    trace.project(5, 4, 3, 1)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-stake-history-clone/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.jsonl', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
