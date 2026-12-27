import importlib.util
import pathlib
import struct
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Image:
    """Minimal image stub: two_byte only needs the raw bytes and
    read_only() for memory loads (loads miss and fall to mem)."""

    def __init__(self, data):
        self.data = data
        self.slots = {}
        self.note_target = None
        self.panic_targets = set()

    def read_only(self, va):
        return None


def run(module, code, xmm=None, regs=None, mem=None):
    image = Image(code + b"\x90" * 8)
    machine = module.Machine(image)
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    for reg, value in (regs or {}).items():
        machine.set_reg(reg, value)
    for at, chunk in (mem or {}).items():
        for i, b in enumerate(chunk):
            machine.mem[at + i] = b
    insn = module.cpu.decode(image.data, 0, 0x1000)
    machine.two_byte(insn, insn.key, 64 if insn.rex & 8 else 32,
                     (insn.rex & 4) << 1, 0x1000)
    return machine


SRC = struct.pack("<2i", -2147483648, 2147483647) + b"\xee" * 8
WANT = struct.pack("<dd", -2147483648.0, 2147483647.0)


class Cvtdq2pdHyperliquidityTest(unittest.TestCase):
    def check(self, name):
        m = load(name)
        # Register form: low two signed dwords widen to doubles;
        # the source upper qword does not participate.
        machine = run(m, bytes.fromhex("f30fe6ca"), xmm={1: b"\xaa" * 16, 2: SRC})
        self.assertEqual(machine.xmm[1], WANT)
        # REX.R destination (xmm9), negative/zero lanes.
        src = struct.pack("<2i", -3, 0) + b"\xee" * 8
        machine = run(m, bytes.fromhex("f3440fe6ca"), xmm={2: src})
        self.assertEqual(machine.xmm[9], struct.pack("<dd", -3.0, 0.0))
        # m64 memory form through [rax]; no 16-byte alignment needed.
        machine = run(m, bytes.fromhex("f30fe608"), regs={0: 0x2004},
                      mem={0x2004: SRC[:8]})
        self.assertEqual(machine.xmm[1], WANT)
        # The 66h form (CVTTPD2DQ) is not silently run as CVTDQ2PD.
        with self.assertRaises(m.cpu.ToolError):
            run(m, bytes.fromhex("660fe6ca"), xmm={2: SRC})
        # The F2 form (CVTPD2DQ) is likewise refused.
        with self.assertRaises(m.cpu.ToolError):
            run(m, bytes.fromhex("f20fe6ca"), xmm={2: SRC})

    def test_ladder(self):
        self.check("hyperliquidity_ladder_115")

    def test_seed(self):
        self.check("hyperliquidity_seed_115")


if __name__ == "__main__":
    unittest.main()
