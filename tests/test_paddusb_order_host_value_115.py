#!/usr/bin/env python3
"""PADDUSB (66 0F DC) in the order host-checks and value-lookups interpreters (#115)."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import order_host_checks_115 as host  # noqa: E402
import order_value_lookups_115 as value  # noqa: E402

MODS = (host, value)


class Image:
    def __init__(self, code):
        self.data = code + bytes(16)
        self.slots, self.note_target, self.panic_targets = {}, None, set()

    def fetch(self, va):
        return cpu.decode(self.data, 0, va)

    def read_only(self, va):
        return None


def run(mod, code, xmm=None, regs=None, mem=None):
    mach = mod.Machine(Image(code), {})
    for reg, val in (xmm or {}).items():
        mach.xmm[reg] = val
    for reg, val in (regs or {}).items():
        mach.set_reg(reg, val)
    for addr, blob in (mem or {}).items():
        for i, byte in enumerate(blob):
            mach.mem[addr + i] = byte
    mach.flags = [True, False, True, False, True]
    mach.pc = 0x1000
    mach.step()
    return mach


class PaddusbTest(unittest.TestCase):
    def test_register_saturation_and_flags(self):
        # paddusb xmm1, xmm2: each byte saturates at 255, no carry
        # between lanes, EFLAGS untouched.
        a = bytes([0, 1, 127, 128, 200, 254, 255, 10] * 2)
        b = bytes([0, 2, 128, 128, 100, 1, 1, 245] * 2)
        want = bytes(min(255, x + y) for x, y in zip(a, b))
        for mod in MODS:
            mach = run(mod, bytes.fromhex("660fdcca"), {1: a, 2: b})
            self.assertEqual(mach.xmm[1], want)
            self.assertEqual(mach.xmm[2], b)
            self.assertEqual(mach.flags, [True, False, True, False, True])
            self.assertEqual(mach.pc, 0x1004)

    def test_memory_source(self):
        # paddusb xmm1, [rax]
        src = bytes(range(16))
        for mod in MODS:
            mach = run(mod, bytes.fromhex("660fdc08"),
                       {1: bytes([250] * 16)}, {cpu.RAX: 0x2000},
                       {0x2000: src})
            self.assertEqual(
                mach.xmm[1],
                bytes(min(255, 250 + i) for i in range(16)))

    def test_rex_extension(self):
        # paddusb xmm9, xmm10
        for mod in MODS:
            mach = run(mod, bytes.fromhex("66450fdcca"),
                       {9: bytes([200] * 16), 10: bytes([60] * 16)})
            self.assertEqual(mach.xmm[9], bytes([255] * 16))

    def test_prefix_forms_fail_closed(self):
        # Bare MMX PADDUSB and F2/F3-prefixed forms are not the SSE2
        # instruction and must stay refused.
        for mod in MODS:
            for code in ("0fdcca", "f2660fdcca", "f3660fdcca"):
                with self.assertRaises((cpu.ToolError, host.ToolError, value.ToolError)):
                    run(mod, bytes.fromhex(code),
                        {1: bytes(16), 2: bytes(16)})


if __name__ == "__main__":
    unittest.main()
