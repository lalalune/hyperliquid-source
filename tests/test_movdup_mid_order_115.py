import importlib.util
import pathlib
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def dec(m, hx):
    return m.decode(lambda va, n: bytes.fromhex(hx).ljust(n, b"\x90"), 0x1000)


# 32-bit lanes little-endian: 0x11111111, 0x22222222, 0x33333333, 0x44444444
SRC = 0x44444444333333332222222211111111


class MovdupMidOrderTest(unittest.TestCase):
    def check(self, name):
        m = load(name)
        for hx, op in [("f20f12ca", "movddup"), ("f30f12ca", "movsldup"),
                       ("f30f16ca", "movshdup")]:
            row = dec(m, hx)
            self.assertEqual((row.op, row.size, row.a, row.b),
                             (op, 4, ("x", 1), ("x", 2)))
        row = dec(m, "f2450f12ca")
        self.assertEqual((row.op, row.size, row.a, row.b),
                         ("movddup", 5, ("x", 9), ("x", 10)))
        # Register execution: low qword / even lanes / odd lanes duplicated.
        for hx, want in [("f20f12ca", 0x22222222111111112222222211111111),
                         ("f30f12ca", 0x33333333333333331111111111111111),
                         ("f30f16ca", 0x44444444444444442222222222222222)]:
            machine = m.Machine(None)
            machine.xmm[2] = SRC
            machine.step(dec(m, hx))
            self.assertEqual(machine.xmm[1], want, hx)
        # MOVDDUP memory form reads only the m64 at [rax] (unaligned ok).
        machine = m.Machine(None)
        machine.regs[0] = m.HEAP_BASE + 1
        machine.memory.write(m.HEAP_BASE + 1, 8, 0x0123456789ABCDEF)
        machine.step(dec(m, "f20f1208"))
        self.assertEqual(machine.xmm[1],
                         0x0123456789ABCDEF0123456789ABCDEF)
        # MOVSLDUP memory form reads an aligned m128; unaligned faults.
        machine = m.Machine(None)
        machine.regs[0] = m.HEAP_BASE
        machine.memory.write(m.HEAP_BASE, 16, SRC)
        machine.step(dec(m, "f30f1208"))
        self.assertEqual(machine.xmm[1], 0x33333333333333331111111111111111)
        machine.regs[0] = m.HEAP_BASE + 4
        with self.assertRaises(m.Halt):
            machine.step(dec(m, "f30f1208"))
        # 66-prefixed forms stay undecodable (not MOVDDUP/MOVSLDUP).
        with self.assertRaises(m.EvidenceError):
            dec(m, "66f20f12ca")

    def test_mid_market(self):
        self.check("mid_market_order_builder_115")

    def test_order_band(self):
        self.check("order_band_gates_115")


if __name__ == "__main__":
    unittest.main()
