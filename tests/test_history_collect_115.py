"""Replay the #115 history collection trace and reject altered operands."""
import copy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-node115-history-selector")
spec = spec_from_file_location("history_collect", PACKET / "collect.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)


class HistoryCollector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = c.load_target()
        cls.target = cls.image.body(c.VA, 812)
        cls.data = json.loads((PACKET / "collect.json").read_text())

    def test_trace_and_control(self):
        c.check_context(self.image)
        self.assertEqual(c.verify(self.data, self.image, self.target), (PACKET / "collect.log").read_text())
        with self.assertRaisesRegex(ValueError, "extent"):
            c.verify(self.data, self.image, self.image.body(c.OTHER, 1572))

    def test_operands(self):
        # Displace every branch and call. Also challenge the row stride,
        # first capture, reused iterator, and reserve receiver separately.
        positions = [i.address + i.size - 1 for i in c.decode(self.target)
                     if i.mnemonic == "call" or i.group(c.cs.CS_GRP_JUMP)]
        self.assertEqual(len(positions), 34)
        for pos in positions + [0x70, 0x21, 0x1a4, 0x282]:
            with self.subTest(offset=hex(pos)):
                altered = bytearray(self.target)
                altered[pos] ^= 1
                with self.assertRaises(ValueError):
                    c.verify(self.data, self.image, altered)

    def test_bindings(self):
        for key, value in (("132", "tree_next"), ("154", "call_mut")):
            changed = copy.deepcopy(self.data)
            changed["source"]["fields"][key][1] = "other_" + value
            with self.assertRaisesRegex(ValueError, "defined callee"):
                c.verify(changed, self.image, self.target)
        changed = copy.deepcopy(self.data)
        changed["source"]["sites"][1][2] = changed["source"]["sites"][2][2]
        with self.assertRaisesRegex(ValueError, "landing pads"):
            c.verify(changed, self.image, self.target)
        before = self.image.slots[0x64DF480]
        self.addCleanup(self.image.slots.__setitem__, 0x64DF480, before)
        self.image.slots[0x64DF480] = "0x635de30"
        with self.assertRaisesRegex(ValueError, "GOT target"):
            c.verify(self.data, self.image, self.target)
