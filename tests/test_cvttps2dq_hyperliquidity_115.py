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


SRC = struct.pack("<4f", 1.9, -1.9, 2147483648.0, float("nan"))
WANT = struct.pack("<4i", 1, -1, -2147483648, -2147483648)


class Cvttps2dqHyperliquidityTest(unittest.TestCase):
    def check(self, name):
        m = load(name)
        # Register form: truncation toward zero; the out-of-range
        # and NaN lanes give the indefinite integer 0x80000000.
        machine = run(m, bytes.fromhex("f30f5bca"), xmm={1: b"\xaa" * 16, 2: SRC})
        self.assertEqual(machine.xmm[1], WANT)
        # REX.R destination (xmm9), exact negative boundary lane.
        src = struct.pack("<4f", -2147483648.0, 0.5, -0.5, float("inf"))
        want = struct.pack("<4i", -2147483648, 0, 0, -2147483648)
        machine = run(m, bytes.fromhex("f3440f5bca"), xmm={2: src})
        self.assertEqual(machine.xmm[9], want)
        # Aligned m128 memory form through [rax].
        machine = run(m, bytes.fromhex("f30f5b08"), regs={0: 0x2000},
                      mem={0x2000: SRC})
        self.assertEqual(machine.xmm[1], WANT)
        # Unaligned m128 faults instead of converting.
        with self.assertRaises(m.cpu.ToolError):
            run(m, bytes.fromhex("f30f5b08"), regs={0: 0x2004},
                mem={0x2004: SRC})
        # The 66h form (CVTPS2DQ) is not silently run as CVTTPS2DQ.
        with self.assertRaises(m.cpu.ToolError):
            run(m, bytes.fromhex("660f5bca"), xmm={2: SRC})

    def test_ladder(self):
        self.check("hyperliquidity_ladder_115")

    def test_seed(self):
        self.check("hyperliquidity_seed_115")


if __name__ == "__main__":
    unittest.main()
