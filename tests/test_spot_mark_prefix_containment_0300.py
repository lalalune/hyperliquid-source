from pathlib import Path
import hashlib
import sys
import unittest
from types import MappingProxyType

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_spot_mark_callers_115 as subject


class PrefixContainmentTests(unittest.TestCase):
    def _run(self, prefix_addr):
        data = bytearray(0x100)
        data[0x80:0x85] = bytes.fromhex("e87b0f0000")
        data[prefix_addr - 0x1000:prefix_addr - 0x1000 + 4] = \
            bytes.fromhex("c6040181")
        data = bytes(data)
        subject.TARGET_SHA256 = hashlib.sha256(data).hexdigest()
        subject.EXPECTED = MappingProxyType({0x2000: MappingProxyType({
            "call_site": 0x1080, "fde": (0x1000, 0x1090),
            "prefix": ((prefix_addr, "c6040181"),),
            "call_bytes": "e87b0f0000"})})
        subject.sections = lambda d: [{
            "name": ".text", "type": 1, "address": 0x1000,
            "offset": 0, "size": 0x100}]
        subject.eh_frame_records = lambda d, s: (
            None, [{"start": 0x1000, "end": 0x1090}])
        return subject.extract(data)

    def test_prefix_outside_caller_fde_is_refused(self):
        with self.assertRaisesRegex(ValueError, "prefix"):
            self._run(0x10A0)

    def test_prefix_after_call_is_refused(self):
        with self.assertRaisesRegex(ValueError, "prefix"):
            self._run(0x1088)

    def test_prefix_inside_caller_before_call_is_accepted(self):
        result = self._run(0x1070)
        self.assertEqual(
            result["callers"][0]["prefix_stores"][0]["address"], 0x1070)


if __name__ == "__main__":
    unittest.main()
