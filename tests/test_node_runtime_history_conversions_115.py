"""RE-012 #3927. Full NV history conversions and ownership, Linux x86-64 #115."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-history-conversions"
V = runpy.run_path(str(PACKET / "verify.py"))


class HistoryConversions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["x"].load_image()

    def test_worker(self):
        records, cases = V["measure"](self.image)
        self.assertEqual(records, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(cases, [json.loads(row) for row in (PACKET / "cases.jsonl").read_bytes().splitlines()])
        self.assertEqual((len(records["functions"]), len(cases)), (51, 90))
        converted = [row for row in cases if row[4]["S"][0] == 31]
        self.assertEqual(len(converted), 15)
        for _, _, _, _, desc, sizes in converted:
            self.assertEqual(desc, {"J": [31, 1], "S": [31, 1]})
            for width in (32, 64):
                self.assertIn(width*31, sizes)
                self.assertIn(width*64, sizes)

    def test_occupied_boundary_and_split(self):
        worker = V["History"](self.image)
        found = worker.project(64, 79, [80])
        self.assertEqual(found[5], [232, 64, 232])
        self.assertIn([80, 41], found[3])
        self.assertEqual(worker.transitions, [])
        low = worker.project(64, 79, [1])
        high = worker.project(64, 79, [V["MAX"]])
        self.assertNotIn([1, 88], low[3])
        self.assertEqual(high[3][-1], [V["MAX"], 88])
        # The low key splits a full leaf in each history.
        for size in (368, 720):
            self.assertEqual(low[5].count(size), high[5].count(size) + 1)

    def test_changed_boundaries_and_nested_operands(self):
        for pc, before, after, message, length in (
            (0x4DC3ADA, 63, 64, "conversion order", 64),
            (0x4DC632B, 63, 64, "conversion order", 64),
            (0x4DE415A, 32, 31, "final ring", 64),
            (0x4DE3F65, 32, 33, "final ring", 64),
            (0x5ACFFF1, 31, 32, "final ring", 30),
            (0x582E8E4, 16, 0, "stake contents", 64),
            (0x5B24EDE, 5, 4, "release identity", 64),
        ):
            with self.subTest(pc=hex(pc)):
                self.assertEqual(self.image.blob[self.image.offset(pc)], before)
                worker = V["History"](self.image, {pc: after})
                with self.assertRaisesRegex(ValueError, message):
                    worker.project(length, 79, [111])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-history-conversions/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.jsonl', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(sha256((PACKET/name).read_bytes()).hexdigest(), digest, name)
