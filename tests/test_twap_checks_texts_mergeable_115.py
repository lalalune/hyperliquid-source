"""RE-006 alt-twap-checks verify.texts: mergeable zero-terminated string sections."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-006-node115-alt-twap-checks-5a18b30"
spec = importlib.util.spec_from_file_location("alt_twap_verify", P / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def head(flags, size, entsize=0):
    return (0, 1, flags, 0, 0, size, 0, 0, 0, entsize)


class Texts(unittest.TestCase):
    def test_mergeable_strings_stop_at_the_nul(self):
        # A pointer table to two texts in one SHF_MERGE|SHF_STRINGS section:
        # each name is that text alone, not it plus every following string.
        heads = [(0,) * 10, head(0x2, 16), head(0x32, 20, 1)]
        content = lambda h: {16: bytes(16), 20: b"alpha\0beta\0gamma\0\0\0\0"}[h[5]]  # noqa: E731
        rows = {1: [(0, 1, ("s", 0, 2, 0, 6), 0), (8, 1, ("s", 0, 2, 6, 5), 0)]}
        self.assertEqual(v.texts(heads, content, rows, 1, 0),
                         "texts:" + b"alpha".hex() + " " + b"beta".hex())

    def test_plain_section_text_is_unchanged(self):
        heads = [(0,) * 10, head(0x2, 8), head(0x2, 5)]
        content = lambda h: {8: bytes(8), 5: b"alpha"}[h[5]]  # noqa: E731
        rows = {1: [(0, 1, ("s", 0, 2, 0, 5), 0)]}
        self.assertEqual(v.texts(heads, content, rows, 1, 0), "texts:" + b"alpha".hex())


if __name__ == "__main__":
    unittest.main()
