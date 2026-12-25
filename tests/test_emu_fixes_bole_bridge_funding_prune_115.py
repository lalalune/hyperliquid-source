import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import bole_rate115  # noqa: E402
import bridge_eth_event_wire_115  # noqa: E402
import funding_premium115  # noqa: E402
import funding_rate115  # noqa: E402
import prune_user_states_115  # noqa: E402

MOD_MAP = {'bole_index_writer_115': bole_index_writer_115, 'bole_rate115': bole_rate115, 'bridge_eth_event_wire_115': bridge_eth_event_wire_115, 'funding_premium115': funding_premium115, 'funding_rate115': funding_rate115, 'prune_user_states_115': prune_user_states_115}


def _reader(raw):
    buf = bytes(raw) + b"\x90" * 16
    return lambda va, n: buf[va - 0x1000:va - 0x1000 + n]


class TestX86EmulatorFixes(unittest.TestCase):
    def test_f6_f7_slash1_test_alias(self):
        for name in ('bole_index_writer_115', 'bole_rate115', 'bridge_eth_event_wire_115', 'funding_premium115', 'funding_rate115', 'prune_user_states_115'):
            mod = MOD_MAP[name]
            row8 = mod.decode(_reader(b"\xf6\xc8\x5a"), 0x1000)
            self.assertEqual(row8.op, "test", name)
            self.assertEqual(row8.width, 1, name)
            self.assertEqual(row8.b, ("i", 0x5A), name)
            row32 = mod.decode(_reader(b"\xf7\xc8\x78\x56\x34\x12"), 0x1000)
            self.assertEqual(row32.op, "test", name)
            self.assertEqual(row32.width, 4, name)
            self.assertEqual(row32.b, ("i", 0x12345678), name)

if __name__ == "__main__":
    unittest.main()
