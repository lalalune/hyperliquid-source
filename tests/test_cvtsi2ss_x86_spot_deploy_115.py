import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import spot_deploy_charge_115 as spot  # noqa: E402
import x86_115 as x86  # noqa: E402

PRESET = 0xAABBCCDDEEFF00112233445566778899

class Cvtsi2ssTests(unittest.TestCase):
    def run_x86(self, code, regs, xmm):
        code = code + b"\x90" * 16
        image = types.SimpleNamespace(offset=lambda va: va - 0x1000, blob=code)
        machine = x86.Machine(image)
        for index, value in regs.items():
            machine.regs[index] = value
        for index, value in xmm.items():
            machine.xmm[index] = value
        insn = x86.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
        self.assertEqual(machine.step(insn), insn.next)
        return machine, insn

    def run_spot(self, code, regs, xmm):
        code = code + b"\x90" * 16
        image = types.SimpleNamespace(
            data=code, fetch=lambda va: cpu.decode(code, va - 0x1000, va))
        machine = spot.Machine(image)
        machine.pc = 0x1000
        for index, value in regs.items():
            machine.set_reg(index, value)
        for index, value in xmm.items():
            machine.xmm[index] = value
        machine.step()
        return machine

    def test_x86_r64_negative_upper_preserved(self):
        machine, insn = self.run_x86(b"\xf3\x48\x0f\x2a\xc3",
                                     {3: (1 << 64) - 3}, {0: PRESET})
        self.assertEqual(insn.op, "cvtsi2ss")
        self.assertEqual(machine.xmm[0], (PRESET & ~0xFFFFFFFF) | 0xC0400000)

    def test_x86_r64_rounds_to_float32_and_memory(self):
        machine, _ = self.run_x86(b"\xf3\x48\x0f\x2a\xc8",
                                  {0: 16777217}, {1: PRESET})
        self.assertEqual(machine.xmm[1], (PRESET & ~0xFFFFFFFF) | 0x4B800000)
        code = b"\xf3\x48\x0f\x2a\x03"
        machine, _ = self.run_x86(code, {3: x86.HEAP_BASE}, {0: PRESET})
        self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x00000000)

    def test_spot_r32_and_r64(self):
        preset = struct.pack("<QQ", PRESET & (1 << 64) - 1, PRESET >> 64)
        machine = self.run_spot(b"\xf3\x0f\x2a\xc3", {3: 0xFFFFFFFD}, {0: preset})
        self.assertEqual(machine.xmm[0], struct.pack("<f", -3.0) + preset[4:])
        machine = self.run_spot(b"\xf3\x48\x0f\x2a\xc8", {0: 16777217}, {1: preset})
        self.assertEqual(machine.xmm[1][:4], struct.pack("<I", 0x4B800000))
        self.assertEqual(machine.xmm[1][4:], preset[4:])

    def test_controls_and_refusals(self):
        code = b"\xf2\x48\x0f\x2a\xc3" + b"\x90" * 16
        insn = x86.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
        self.assertEqual(insn.op, "cvtsi2sd")
        for bad in (b"\x0f\x2a\xc3", b"\x66\xf3\x48\x0f\x2a\xc3"):
            code = bad + b"\x90" * 16
            with self.assertRaises(x86.EvidenceError):
                x86.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)

if __name__ == "__main__":
    unittest.main()
