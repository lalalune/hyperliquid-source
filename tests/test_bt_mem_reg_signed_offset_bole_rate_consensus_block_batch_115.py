#!/usr/bin/env python3
"""BT-family register index into memory in bole-rate / consensus-block-batch (#115).

With a memory destination the register index of BT/BTS/BTR/BTC is a signed
bit offset from the base address, not masked to the operand width (the
immediate and register forms do mask).  bole_rate115 masked BT's index
while its BTS/BTR/BTC arm already used the signed offset, and
consensus_block_batch_115 halted on any memory index outside the addressed
word for the whole family.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bole_rate115 as bole  # noqa: E402
import consensus_block_batch_115 as consensus  # noqa: E402

MODULES = (bole, consensus)
HEAP = 0x600000000  # HEAP_BASE in both tools
BASE = HEAP + 0x100


class FakeImage:
    """Heap-only stand-in: no statics, no relative relocations."""

    blob = b""

    def relative(self):
        return {}

    def offset(self, va):
        raise bole.EvidenceError("no image")


def run(mod, code, rcx=0, rax=BASE):
    machine = mod.Machine(FakeImage())
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RCX] = rcx
    machine.memory.put_bytes(BASE - 16, bytes(96))
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    return machine, row


def step(mod, code, rcx=0, preset=()):
    machine, row = run(mod, code, rcx)
    for addr, value in preset:
        machine.memory.put_bytes(addr, bytes([value]))
    machine.step(row)
    return machine


class BtMemRegSignedOffset(unittest.TestCase):
    def test_bt_beyond_word_both(self):
        # bt [rax], rcx with rcx=65 reads bit 1 of the byte at rax+8.
        for mod in MODULES:
            m = step(mod, bytes.fromhex("480fa308"), rcx=65,
                     preset=[(BASE, 0x00), (BASE + 8, 0x02)])
            self.assertTrue(m.cf, mod.__name__)
            m = step(mod, bytes.fromhex("480fa308"), rcx=65,
                     preset=[(BASE, 0x02), (BASE + 8, 0x00)])
            self.assertFalse(m.cf, mod.__name__)

    def test_bt_negative_offset_both(self):
        # rcx=-1 reads the top bit of the byte before rax.
        for mod in MODULES:
            m = step(mod, bytes.fromhex("480fa308"), rcx=(1 << 64) - 1,
                     preset=[(BASE - 1, 0x80), (BASE + 7, 0x00)])
            self.assertTrue(m.cf, mod.__name__)

    def test_bts_btr_btc_beyond_word_both(self):
        for mod in MODULES:
            m = step(mod, bytes.fromhex("480fab08"), rcx=65)  # bts
            self.assertFalse(m.cf, mod.__name__)
            self.assertEqual(m.memory.bytes_at(BASE + 8, 1), b"\x02")
            m = step(mod, bytes.fromhex("480fb308"), rcx=65,
                     preset=[(BASE + 8, 0xFF)])  # btr
            self.assertTrue(m.cf, mod.__name__)
            self.assertEqual(m.memory.bytes_at(BASE + 8, 1), b"\xfd")
            m = step(mod, bytes.fromhex("480fbb08"), rcx=65)  # btc
            self.assertFalse(m.cf, mod.__name__)
            self.assertEqual(m.memory.bytes_at(BASE + 8, 1), b"\x02")

    def test_register_and_immediate_forms_still_mask_both(self):
        for mod in MODULES:
            # bt rax, rcx masks 65 to bit 1 of rax itself.
            m = step(mod, bytes.fromhex("480fa3c8"), rcx=65)
            m.regs[mod.RAX] = 0x02
            m.step(mod.decode(
                lambda va, n: bytes.fromhex("480fa3c8").ljust(16, b"\x90")[:n],
                0x1000))
            self.assertTrue(m.cf, mod.__name__)
            # bt [rax], 65 masks the immediate to bit 1 at rax.
            m = step(mod, bytes.fromhex("480fba2041"),
                     preset=[(BASE, 0x02), (BASE + 8, 0x00)])
            self.assertTrue(m.cf, mod.__name__)


if __name__ == "__main__":
    unittest.main()
