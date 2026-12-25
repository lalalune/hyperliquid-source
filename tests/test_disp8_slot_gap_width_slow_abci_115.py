"""disp8 sign, slot qword width and duration field widths (#115)."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import slow_abci_block_sender_115 as sender
import slow_abci_driver_recv_115 as driver


class Disp8SlotGapWidthTests(unittest.TestCase):
    def test_negative_disp8_reads(self):
        # mov rax,[r13-0x20] = 49 8b 45 e0; mov rcx,[r13+0x20] = 49 8b 4d 20
        code = bytes.fromhex('498b45e0') + bytes.fromhex('498b4d20')
        orig = sender.read_va
        sender.read_va = lambda data, lo, n: code[:n]
        try:
            self.assertEqual(sender.r13_disp8_reads(b'', 0x1000, 0x1008, -0x20), [0x1000])
            self.assertEqual(sender.r13_disp8_reads(b'', 0x1000, 0x1008, 0x20), [0x1004])
            for bad in (32.0, True, 128, -129):
                with self.assertRaises(ValueError):
                    sender.r13_disp8_reads(b'', 0x1000, 0x1008, bad)
        finally:
            sender.read_va = orig

    def test_slot_calls_qword_width(self):
        # call [rip+0x10] at 0x2000 -> slot 0x2016
        code = b'\xff\x15' + struct.pack('<i', 0x10)
        orig = sender.text
        sender.text = lambda data: (0x2000, code)
        try:
            self.assertEqual(sender.slot_calls(b'', 0x2016), [0x2000])
            self.assertEqual(sender.slot_calls(b'', 0x2016 + (1 << 64)), [0x2000])
            for bad in (float(0x2016), True):
                with self.assertRaises(ValueError):
                    sender.slot_calls(b'', bad)
        finally:
            sender.text = orig

    def test_gap_seconds_field_widths(self):
        self.assertEqual(driver.gap_seconds(-1, 0), 0.0)
        self.assertEqual(driver.gap_seconds(0, 250000000), 0.25)
        self.assertEqual(driver.gap_seconds(59, 500000000), 59.5)
        self.assertEqual(driver.gap_seconds(3600, 0), 60.0)
        # nanos is a u32 field: 2**32 wraps to 0
        self.assertEqual(driver.gap_seconds(1, 1 << 32), 1.0)
        for bad in ((True, 0), (0.5, 0), ('5', 0), (1, 0.0), (1, False)):
            with self.assertRaises(ValueError):
                driver.gap_seconds(*bad)


if __name__ == '__main__':
    unittest.main()
