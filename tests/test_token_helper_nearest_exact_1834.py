"""Regression: equidistant nearest helper candidates must be refused."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-token-row-relocation-fields"
spec = importlib.util.spec_from_file_location("token_row_1834", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

BASE = v.START - 100000


class Image:
    def __init__(self, slots):
        self.secs = {".text": {"address": BASE}}
        self.slots = slots
        self.fdes = {0x1000: {}, 0x2000: {}}


class NearestExact(unittest.TestCase):
    def test_tied_nearest_refused(self):
        clone = [v.START - 1000, v.START + 1000] + [v.START + 10000 * i for i in range(2, 7)]
        release = [v.START + 2000, v.START + 30000, v.START + 40000]
        reply = [v.START + 3000, v.START + 50000]
        helpers = [(b"", [(0, 9, -4, "_rjem_malloc", None)]),
                   (b"", [(0, 9, -4, "_rjem_sdallocx", None)]),
                   (b"", [(0, 9, -4, "_Unwind_Resume", None)])]
        text = bytes(300000)
        malloc = v.relative(text, clone[0] - BASE, BASE)
        sdalloc = v.relative(text, release[0] - BASE, BASE)
        image = Image({malloc: hex(0x1000), sdalloc: hex(0x2000)})
        with patch.object(v, "helper_candidates",
                          side_effect=[clone, release, reply]):
            with self.assertRaisesRegex(ValueError, "helper ambiguity"):
                v.helper_edges(image, text, helpers)


if __name__ == "__main__":
    unittest.main()
