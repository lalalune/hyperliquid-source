import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-hipdeploy-relocation-fields"
spec = importlib.util.spec_from_file_location("hipdeploy_1934", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import struct
import unittest


class HelperExact(unittest.TestCase):
    def test_out_of_range_relocation_does_not_match(self):
        helper = {"body": b"abcd".hex(), "relocations": [{"offset": 100}]}
        self.assertFalse(v.match_helper(b"abcd", helper))

    def test_overlapping_relocations_do_not_match(self):
        helper = {"body": b"abcdefgh".hex(),
                  "relocations": [{"offset": 0}, {"offset": 2}]}
        self.assertFalse(v.match_helper(b"abcdefgh", helper))

    def test_zero_peer_offset_refused(self):
        census = object.__new__(v.Census)
        addr, target = 0x10000, 0x20000
        body = bytearray(8)
        struct.pack_into("<i", body, 0, target - addr - 4)
        body[-1] = 0xe8
        census.frames = {addr: {"end": addr + 8}, target: {"end": target + 8}}
        census.body = lambda a: bytes(body)
        with self.assertRaisesRegex(ValueError, "peer extent"):
            census.peer((addr, 0))


if __name__ == "__main__":
    unittest.main()
