import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
# vault_move_115 imports elf_index/fde_extents at module level; stub them
# so the evaluator can be exercised without the node binary.
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
import vault_move_115 as target  # noqa: E402


class _Image:
    def __init__(self, code):
        self._code = code + b"\x90" * 16

    def code(self, va, size):
        return self._code[:size]

    def section_of(self, at):
        return (None,)

    relative = {}


def run(code, regs=None, xmm=None):
    machine = target.Machine.__new__(target.Machine)
    machine.image = _Image(code)
    machine.override = {}
    machine.cache = {}
    machine.reset()
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(0x1000)
    return machine


def dbits(x):
    return int.from_bytes(struct.pack("<d", x), "little")


class Cvt66Tests(unittest.TestCase):
    def test_cvtsi2sd_66_before_f2_reads_r32(self):
        # 66 F2 0F 2A C0: CVTSI2SD xmm0, eax. The 66 prefix is not an
        # operand-size override for this form (only r/m32, or r/m64
        # with REX.W), so eax=0x00018000 converts as 98304.0, not as
        # the low word 0x8000 sign-extended (-32768.0).
        machine = run(b"\x66\xf2\x0f\x2a\xc0", regs={0: 0x00018000})
        self.assertEqual(machine.xmm[0] & target.M64, dbits(98304.0))

    def test_cvttsd2si_66_before_f2_writes_r32(self):
        # 66 F2 0F 2C C0: CVTTSD2SI eax, xmm0. 70000.0 fits the r32
        # destination and zero-extends; it is not out of range for a
        # 16-bit destination (indefinite 0x8000, upper bits kept).
        machine = run(b"\x66\xf2\x0f\x2c\xc0",
                      regs={0: 0xDEADBEEF00000000}, xmm={0: dbits(70000.0)})
        self.assertEqual(machine.regs[0], 70000)

    def test_cvt_plain_and_rexw_unchanged(self):
        machine = run(b"\xf2\x0f\x2a\xc0", regs={0: 0x00018000})
        self.assertEqual(machine.xmm[0] & target.M64, dbits(98304.0))
        machine = run(b"\x66\xf2\x48\x0f\x2a\xc0", regs={0: 0x00018000})
        self.assertEqual(machine.xmm[0] & target.M64, dbits(98304.0))
        machine = run(b"\xf2\x48\x0f\x2c\xc0", xmm={0: dbits(-70000.0)})
        self.assertEqual(machine.regs[0], (-70000) & target.M64)


if __name__ == "__main__":
    unittest.main()
