import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import weighted_comparison_static as m

GENUINE = struct.pack("<QQq", 0x6475BD8, 8, 0x449EFC)
CONFLICT = struct.pack("<QQq", 0x6475BD8, 8, 0xDEAD)


def _elf(rela_payloads):
    shstr = b"\x00.rela.dyn\x00.shstrtab\x00"
    rela_offs = []
    off = 0x100
    for payload in rela_payloads:
        rela_offs.append(off)
        off += max(len(payload), 1)
    shstr_off = off
    shoff = shstr_off + len(shstr)
    shoff += (-shoff) % 8
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 2 + len(rela_payloads), 1 + len(rela_payloads))
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    for payload, rela_off in zip(rela_payloads, rela_offs):
        buf[rela_off:rela_off + len(payload)] = payload
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    headers = [b"\x00" * 64]
    for payload, rela_off in zip(rela_payloads, rela_offs):
        headers.append(struct.pack("<IIQQQQIIQQ", 1, 4, 2, 0x600000, rela_off, len(payload), 0, 0, 8, 24))
    headers.append(struct.pack("<IIQQQQIIQQ", 11, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))
    return bytes(buf) + b"".join(headers)


class TestRelaMap(unittest.TestCase):
    def test_genuine_record_accepted(self):
        self.assertEqual(m.rela_map(_elf([GENUINE])), {0x6475BD8: (8, 0x449EFC)})

    def test_duplicate_slot_refused(self):
        with self.assertRaises(ValueError):
            m.rela_map(_elf([CONFLICT + GENUINE]))

    def test_truncated_table_refused(self):
        with self.assertRaises(ValueError):
            m.rela_map(_elf([GENUINE + b"\x00"]))

    def test_second_rela_dyn_section_refused(self):
        with self.assertRaises(ValueError):
            m.rela_map(_elf([GENUINE, CONFLICT]))


if __name__ == "__main__":
    unittest.main()
