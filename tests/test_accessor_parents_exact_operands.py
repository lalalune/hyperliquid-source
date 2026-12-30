import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import struct

# Stub the ELF siblings: one allocated section mapping VA 0x1000.
_elf = types.ModuleType("elf_index")
_elf.sections = lambda data: [{
    "name": ".text", "type": 1, "flags": 2,
    "address": 0x1000, "size": len(data), "offset": 0}]
sys.modules["elf_index"] = _elf
_fde = types.ModuleType("fde_extents")
_fde.fde_extents = lambda data: (None, [], None)
sys.modules["fde_extents"] = _fde

import accessor_parents as m


def _data():
    buf = bytearray(0x100)
    # lea rax,[rip+disp] at VA 0x1000 -> target 0x1100
    buf[0:3] = b"\x48\x8d\x05"
    struct.pack_into("<i", buf, 3, 0x1100 - 0x1007)
    return bytes(buf)


class ExactOperands(unittest.TestCase):
    def test_malformed_refused(self):
        data = _data()
        for reg in (bytearray(b"\x48\x8d\x05"), [0x48, 0x8D, 0x05],
                    b"\x48\x8d", "lea", None):
            with self.assertRaises(ValueError, msg=repr(reg)):
                m.require_lea(data, 0x1000, reg, 0x1100)
        for target in (True, float(0x1100), "1100", None):
            with self.assertRaises(ValueError, msg=repr(target)):
                m.require_lea(data, 0x1000, b"\x48\x8d\x05", target)
        for va in (True, float(0x1000), "1000", None):
            with self.assertRaises(ValueError, msg=repr(va)):
                m.require_io_vtable({"map": {}}, data, {0x1000}, va)
        with self.assertRaises(ValueError):
            m.require_io_vtable({"map": {}}, data, [0x1000], 0x1000)
        fdes = {0x1000: {"start": 0x1000, "end": 0x1100, "bytes": 0x100}}
        for entry in ("abc", {"vtable": 1},
                      (0x2000, b"488905", [0x1000]),
                      (0x2000, "488905", [float(0x1000)]),
                      (True, "488905", [0x1000])):
            with self.assertRaises(ValueError, msg=repr(entry)):
                m.pair_sites({"map": {}}, data, fdes, {0x2000},
                             0x1000, entry)
        self.assertEqual(m.main("check"), 2)
        self.assertEqual(m.main(["prog", b"check"]), 2)

    def test_well_formed_preserved(self):
        data = _data()
        self.assertIsNone(m.require_lea(data, 0x1000, b"\x48\x8d\x05", 0x1100))
        with self.assertRaises(ValueError):
            m.require_lea(data, 0x1000, b"\x48\x8d\x05", 0x1200)
        self.assertEqual(m.main(["prog"]), 2)


if __name__ == "__main__":
    unittest.main()
