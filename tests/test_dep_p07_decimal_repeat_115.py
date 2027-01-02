import importlib.util
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-p07-decimal-repeat"
spec = importlib.util.spec_from_file_location("decimal_repeat_p07", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class P07DecimalRepeatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))

    def test_population(self):
        self.assertEqual(census.check(self.image, self.blob, self.doc), (5, 3496, 3288, 41, 0))
        shard = json.loads((ROOT / census.SHARD).read_text(encoding='utf-8'))
        # The shard rows as this packet wrote them, under any rust-alloc relocation fill wave.
        self.assertEqual({**shard, "windows": [unfilled(w, DEPENDENCY_WAVES) for w in shard["windows"]]},
                         census.windows(self.doc))
        self.assertEqual([w["start"] for w in shard["windows"]], [0x5C461A0])

    def test_display_calls_repeat(self):
        code = self.image.read(0x5C449C0, 0x5C44B3F)
        at = 0x5C44A39 - 0x5C449C0
        self.assertEqual(code[at], 0xE8)
        self.assertEqual(0x5C44A39 + 5 + int.from_bytes(code[at + 1:at + 5], "little", signed=True), 0x5C461A0)

    def test_only_repeat_is_new(self):
        new = [r["start"] for r in self.doc["records"] if not r["already_registered"]]
        self.assertEqual(new, [0x5C461A0])

    def test_tamper_is_rejected(self):
        bad = bytearray(self.blob)
        bad[100] ^= 1
        with self.assertRaises(SystemExit):
            census.check(self.image, bytes(bad), self.doc)


if __name__ == "__main__":
    unittest.main()
