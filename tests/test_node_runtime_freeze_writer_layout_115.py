"""RE-012 #3927. Independently vary the two freeze observations in #115."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-freeze-writer-layout"
V = runpy.run_path(str(PACKET / "verify.py"))


class FreezeWriterLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["x"].load_image()
        cls.writer = json.loads((PACKET / "writer.json").read_bytes())

    def test_two_observations(self):
        rows = V["measure"](self.image, self.writer)
        self.assertEqual(json.loads(json.dumps(rows)), [
            json.loads(line) for line in (PACKET / "cases.jsonl").read_bytes().splitlines()])
        flags = Counter()
        for (height, _), _, _, code, trace in rows:
            if code is None:
                self.assertIsNone(trace)
                continue
            data = bytes.fromhex(code)
            flags[data[32], data[76]] += 1
            self.assertEqual("W" in trace, bool(data[32]))
            self.assertEqual("H" in trace, height % 11 == 0)
        self.assertEqual(len(rows), 168)
        self.assertEqual(flags, {(0, 0): 72, (0, 1): 36, (1, 0): 16, (1, 1): 24})

    def test_distinct_header_words(self):
        # No dereference. Compare the three words after all five copy ranges.
        header = V["words"](7, V["x"].HEAP_BASE + 0xa000, 3)
        first, second = (11, 11), (12, None)
        for layout, code in (
            (V["NODE"], V["x"].Machine(self.image).read_code(V["VA"], 2248)),
            (V["RUST"], bytes.fromhex(self.writer["body"])),
        ):
            result = V["Result"](self.image, code, layout).project(first, second, 0xaa, header)
            self.assertEqual(result, header + V["expected"](first, second, 0xaa)[24:])

    def test_reject_old_tuple_and_changed_copies(self):
        old = json.loads((V["CLEANUP"] / "compiler.json").read_bytes())["writer"]
        with self.assertRaisesRegex(ValueError, "Rust projection"):
            V["measure"](self.image, old)
        for at, before, after in (
            (0x315, 0x94, 0x95),  # invert the pause comparison
            (0x358, 0x82, 0x86),  # reject equality as well as a stale schedule
            (0x4d7, 0xe0, 0xd0),  # timed record
            (0x55c, 0x70, 0x60),  # untuple
            (0x622, 0x30, 0x20),  # saved destination
        ):
            with self.subTest(at=hex(at)):
                body = bytearray.fromhex(self.writer["body"])
                self.assertEqual(body[at], before)
                body[at] = after
                with self.assertRaisesRegex(ValueError, "Rust projection"):
                    V["measure"](self.image, dict(self.writer, body=body.hex()))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-freeze-writer-layout/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'cases.jsonl', 'offline.log', 'outcome.patch', 'verify.py', 'writer.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
