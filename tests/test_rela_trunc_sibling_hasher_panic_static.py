import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import sibling_hasher_panic_static as m


class TestTruncatedRelaDyn(unittest.TestCase):
    def test_rejects_non_multiple_of_24_rela_dyn_section(self):
        data = b"\x00" * 0x200
        secs = {".rela.dyn": {"offset": 0x100, "size": 36}}
        with self.assertRaises(ValueError):
            m._relocations(secs, data)


if __name__ == "__main__":
    unittest.main()
