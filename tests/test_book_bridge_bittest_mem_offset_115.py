#!/usr/bin/env python3
"""Bit-test family memory bit-offset semantics (#115).

With a memory destination and a register index, BT/BTS/BTR/BTC treat the
index as a *signed bit offset* from the base address, not masked to the
operand width: bts [rax],rcx with rcx=65 sets bit 1 of the byte at
rax+8, and rcx=-1 sets bit 7 of the byte at rax-1.  Register
destinations and immediate indices (0f ba /4-/7) stay masked.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name, attrs in (("elf_index", {"sections": lambda blob: []}),
                    ("fde_extents", {"eh_frame_records": lambda blob, secs: []})):
    stub = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(stub, key, value)
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("book_peer_clear_115"), load("bridge_eth_event_wire_115")]


def decode(mod, hexbytes, va=0x1000):
    code = bytes.fromhex(hexbytes)
    return mod.decode(lambda addr, count: code.ljust(16, b"\x90")[:count], va)


def base(mod):
    """Inside the heap, so that a negative bit offset stays in it."""
    return mod.HEAP_BASE + 16


class BitTestMemOffset(unittest.TestCase):
    def machine(self, mod, rcx):
        machine = mod.Machine(None)
        machine.regs[mod.RAX] = base(mod)
        machine.regs[mod.RCX] = rcx
        return machine

    def test_bts_memory_signed_bit_offset(self):
        for mod in MODULES:
            # 48 0f ab 08: bts [rax], rcx ; rcx=65 -> byte rax+8 bit 1
            machine = self.machine(mod, 65)
            machine.step(decode(mod, "480fab08"))
            self.assertEqual(machine.memory.read(base(mod) + 8, 1), 0x02)
            self.assertEqual(machine.memory.read(base(mod), 1), 0x00)
            self.assertFalse(machine.cf)
            # rcx=-1 -> byte rax-1 bit 7; CF reports the old bit
            machine = self.machine(mod, (1 << 64) - 1)
            machine.memory.write(base(mod) - 1, 1, 0x80)
            machine.step(decode(mod, "480fab08"))
            self.assertTrue(machine.cf)
            self.assertEqual(machine.memory.read(base(mod) - 1, 1), 0x80)
            # 32-bit form: 0f ab 08 with ecx=-8 -> byte rax-1 bit 0
            machine = self.machine(mod, 0xFFFFFFF8)
            machine.step(decode(mod, "0fab08"))
            self.assertEqual(machine.memory.read(base(mod) - 1, 1), 0x01)

    def test_bt_btr_btc_memory_signed_bit_offset(self):
        for mod in MODULES:
            # 48 0f a3 08: bt [rax], rcx (rcx=65) reads rax+8, no write
            machine = self.machine(mod, 65)
            machine.memory.write(base(mod) + 8, 1, 0x02)
            machine.step(decode(mod, "480fa308"))
            self.assertTrue(machine.cf)
            self.assertEqual(machine.memory.read(base(mod) + 8, 1), 0x02)
            # 48 0f b3 08: btr [rax], rcx clears that bit only
            machine.step(decode(mod, "480fb308"))
            self.assertTrue(machine.cf)
            self.assertEqual(machine.memory.read(base(mod) + 8, 1), 0x00)
            # 48 0f bb 08: btc [rax], rcx toggles it back on
            machine.step(decode(mod, "480fbb08"))
            self.assertFalse(machine.cf)
            self.assertEqual(machine.memory.read(base(mod) + 8, 1), 0x02)

    def test_register_and_immediate_indices_stay_masked(self):
        for mod in MODULES:
            # 48 0f ab c8: bts rax, rcx ; rcx=65 masks to bit 1
            machine = self.machine(mod, 65)
            machine.regs[mod.RAX] = 0
            machine.step(decode(mod, "480fabc8"))
            self.assertEqual(machine.regs[mod.RAX], 0x02)
            # 0f ba /5-/7 imm8 forms: bts/btr/btc rax, 65 -> bit 1
            machine.regs[mod.RAX] = 0
            machine.step(decode(mod, "480fbae841"))  # bts rax, 65
            self.assertEqual(machine.regs[mod.RAX], 0x02)
            machine.step(decode(mod, "480fbaf841"))  # btc rax, 65
            self.assertTrue(machine.cf)
            self.assertEqual(machine.regs[mod.RAX], 0x00)
            machine.regs[mod.RAX] = 0xFF
            machine.step(decode(mod, "480fbaf041"))  # btr rax, 65
            self.assertEqual(machine.regs[mod.RAX], 0xFD)
            machine.step(decode(mod, "480fbae001"))  # bt rax, 1 control
            self.assertFalse(machine.cf)
            # immediate memory form masks within the operand:
            # 48 0f ba 28 09: bts [rax], 9 -> byte rax+1 bit 1
            machine = self.machine(mod, 0)
            machine.step(decode(mod, "480fba2809"))
            self.assertEqual(machine.memory.read(base(mod) + 1, 1), 0x02)
            # 0f ba /3 is not a bit-test form
            with self.assertRaises(mod.EvidenceError):
                decode(mod, "480fbad801")


if __name__ == "__main__":
    unittest.main()
