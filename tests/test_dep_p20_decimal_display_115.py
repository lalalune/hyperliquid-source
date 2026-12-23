import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p20-decimal-display"
spec = importlib.util.spec_from_file_location("decimal_display_p20", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class P20DecimalDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def test_population(self):
        self.assertEqual(census.check(self.image, self.blob, self.doc), (2, 1924, 1828, 27, 0))
        shard = json.loads((ROOT / census.SHARD).read_text())
        self.assertEqual(shard, census.windows(self.doc))
        self.assertEqual([w["start"] for w in shard["windows"]], [0x5C43040, 0x5C449C0])

    def test_wrapper_calls_the_worker(self):
        code = self.image.read(0x5C449C0, 0x5C44B3F)
        at = 0x5C449EF - 0x5C449C0
        self.assertEqual(code[at], 0xE8)
        self.assertEqual(0x5C449EF + 5 + int.from_bytes(code[at + 1:at + 5], "little", signed=True), 0x5C43040)

    def test_tamper_is_rejected(self):
        bad = bytearray(self.blob)
        bad[100] ^= 1
        with self.assertRaises(SystemExit):
            census.check(self.image, bytes(bad), self.doc)


if __name__ == "__main__":
    unittest.main()
