"""RE-010 #3917: saved comparison of the event record's JSON writer 0x51cbc40."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3917-bridge-event-writer'
VARIANTS = ['CDeposit', 'Delegation', 'CWithdrawal', 'LedgerUpdate', 'ValidatorRewards', 'Funding',
            'GossipPriorityAuctionRestart', 'CreateSubAccount']


class BridgeEventWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        saved = list(sys.path)
        spec = importlib.util.spec_from_file_location('bridge_event_writer', PACKET / 'census.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        sys.path[:] = saved
        cls.census = module.census
        cls.doc = cls.census.verify()
        cls.target = cls.census.Target()

    def test_window(self):
        self.assertEqual([(w['start'], w['end']) for w in self.doc['windows']], [(0x51cbc40, 0x51ccb5e)])

    def test_switch_order_gives_the_variant_names(self):
        # lea rcx, [rip + table] at +0x2d; each arm loads its name with lea rsi before the first 0x50a3510 call.
        start, read = 0x51cbc40, self.target.read
        table = start + 0x34 + struct.unpack('<i', read(start + 0x30, 4))[0]
        for tag, name in enumerate(VARIANTS):
            arm = table + struct.unpack('<i', read(table + 4 * tag, 4))[0]
            code = read(arm, 0x60)
            i = next(i for i in range(len(code)) if code[i:i + 3] == b'\x48\x8d\x35' and code[i + 7] == 0xba)
            text = arm + i + 7 + struct.unpack('<i', code[i + 3:i + 7])[0]
            size = struct.unpack('<I', code[i + 8:i + 12])[0]
            self.assertEqual(read(text, size), name.encode())


if __name__ == '__main__':
    unittest.main()
