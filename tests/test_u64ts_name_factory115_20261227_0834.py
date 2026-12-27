import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import u64ts_name_factory115 as packet


def readelf_output(extra_lines=(), omit_slot=None):
    lines = []
    for func, entries in packet.VTABLE_SLOTS.items():
        for _vtable, base, offset in entries:
            slot = base + offset
            if slot == omit_slot:
                continue
            lines.append("%x 0000 R_X86_64_RELATIVE %x" % (slot, func))
    lines.extend(extra_lines)
    return "\n".join(lines) + "\n"


def run_verify(output):
    fake = mock.Mock(stdout=output)
    with mock.patch.object(packet.subprocess, 'run', return_value=fake):
        return packet.verify_vtable_slots('hl-node')


class VtableSlotTests(unittest.TestCase):
    def test_expected_slots_verify(self):
        self.assertTrue(run_verify(readelf_output()))

    def test_duplicate_slot_raises(self):
        # A wrong first record for a slot was masked when the
        # expected record for the same slot came second.
        func, entries = next(iter(packet.VTABLE_SLOTS.items()))
        slot = entries[0][1] + entries[0][2]
        wrong_first = "%x 0000 R_X86_64_RELATIVE %x" % (slot, 0x1234)
        with self.assertRaises(ValueError):
            run_verify(wrong_first + "\n" + readelf_output())

    def test_missing_slot_raises_value_error(self):
        func, entries = next(iter(packet.VTABLE_SLOTS.items()))
        slot = entries[0][1] + entries[0][2]
        with self.assertRaises(ValueError):
            run_verify(readelf_output(omit_slot=slot))


if __name__ == '__main__':
    unittest.main()
