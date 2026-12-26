import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115 as router  # noqa: E402
import bridge_eth_event_wire_115 as wire  # noqa: E402

VA = 0x1000
MODULES = (router, wire)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, rcx=0, rbx=0, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xAAAAAAAAAAAAAAAA] * 16
    emu.regs[1] = rcx  # rcx, the VEX.vvvv count register
    emu.regs[3] = rbx  # rbx, register source / memory base
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.of = emu.zf = emu.sf = emu.pf = True
    emu.step(row)
    return emu, row


class SarxShlxShrxTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # sarx/shlx/shrx %rcx,%rbx,%rax (gcc): dest=rax, src=rbx.
            for code, op in (("c4e2f2f7c3", "sarx"), ("c4e2f1f7c3", "shlx"),
                             ("c4e2f3f7c3", "shrx")):
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.width, row.size), (op, 8, 5))
                self.assertEqual((row.a, row.b, row.target),
                                 (("r", 0), ("r", 3), 1))
            # sarx %ecx,%ebx,%eax (gcc): 32-bit form.
            row = decode(mod, bytes.fromhex("c4e272f7c3"))
            self.assertEqual((row.op, row.width, row.size), ("sarx", 4, 5))
            # Memory source: shlx %ecx,(%rbx),%eax (gcc).
            row = decode(mod, bytes.fromhex("c4e271f703"))
            self.assertEqual((row.op, row.width), ("shlx", 4))
            self.assertEqual(row.b[0], "m")
            # pp=none (BEXTR), L=1, wrong map, non-F7 stay undecodable.
            for bad in ("c4e2f0f7c3", "c4e2f6f7c3", "c4e3f2f7c3",
                        "c4e2f2f5c3"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(bad))
            # Sibling SAR still decodes.
            self.assertEqual(decode(mod, bytes.fromhex("48d3f8")).op, "sar")

    def test_execute_64_flags_preserved(self):
        for mod in MODULES:
            # SARX sign-fills: 0x8000...0 >> 4 (count 68 masked to 4).
            emu, _ = run(mod, bytes.fromhex("c4e2f2f7c3"),
                         rcx=68, rbx=0x8000000000000000)
            self.assertEqual(emu.regs[0], 0xF800000000000000)
            self.assertTrue(emu.cf and emu.of and emu.zf and emu.sf
                            and emu.pf)
            # SHLX: 0x1234 << 8; SHRX: 0x8000...0 >> 4 zero-fills.
            emu, _ = run(mod, bytes.fromhex("c4e2f1f7c3"),
                         rcx=8, rbx=0x1234)
            self.assertEqual(emu.regs[0], 0x123400)
            emu, _ = run(mod, bytes.fromhex("c4e2f3f7c3"),
                         rcx=4, rbx=0x8000000000000000)
            self.assertEqual(emu.regs[0], 0x0800000000000000)
            # Count 0 leaves the source unchanged.
            emu, _ = run(mod, bytes.fromhex("c4e2f1f7c3"),
                         rcx=0, rbx=0xDEADBEEF)
            self.assertEqual(emu.regs[0], 0xDEADBEEF)

    def test_execute_32_zero_extends_and_memory_source(self):
        for mod in MODULES:
            # SARX 32-bit: 0x80000000 >> 4 sign-fills, zero-extended;
            # count 36 masked to 4 (5-bit mask).
            emu, _ = run(mod, bytes.fromhex("c4e272f7c3"),
                         rcx=36, rbx=0x80000000)
            self.assertEqual(emu.regs[0], 0xF8000000)
            # Memory source at [rbx=0x2000]: SHLX 0x1234 << 4.
            emu, _ = run(mod, bytes.fromhex("c4e271f703"),
                         rcx=4, rbx=0x2000, mem=0x1234)
            self.assertEqual(emu.regs[0], 0x12340)


if __name__ == "__main__":
    unittest.main()
