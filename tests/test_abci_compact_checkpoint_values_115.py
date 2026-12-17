"""Static controls for seven #115 ABCI child codecs."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-closure/compact-values"
spec = importlib.util.spec_from_file_location("checkpoint_values", PACKET / "verify.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class CompactValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = model.elf.Target()

    def test_verify(self):
        rows = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(model.evidence(self.target), rows)

    def test_swapped_chain_tags(self):
        t = self.target
        ops = t.disassemble(0x56763f0, t.body(0x56763f0))
        read = t.read

        def swapped(at, size):
            data = read(at, size)
            return data[4:8] + data[:4] + data[8:] if size == 16 else data

        with patch.object(t, "read", swapped), self.assertRaisesRegex(ValueError, "enum order"):
            model.variants(t, ops, "chn", 0x57cf860)

    def test_flag_marker_and_input_register(self):
        t = self.target
        for start, reg, marker in [(0x56783a0, "r8d", 0x57d0b20),
                                   (0x2b70c30, "edx", 0x25eab50),
                                   (0x2ce8da0, "r8d", 0x25eab50)]:
            ops = [s for _, s in model.frame.instructions(t, start, t.body(start))]
            for original, wrong in [("or bpl, 0xc2", "or bpl, 0xc3"),
                                    (f"mov ebp, {reg}", "mov ebp, esi")]:
                changed = ops.copy()
                changed[ops.index(original)] = wrong
                with self.assertRaises(ValueError):
                    model.check_flag(changed, reg, marker)
