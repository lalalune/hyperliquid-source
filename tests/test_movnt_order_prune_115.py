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


SRC = 0x44444444333333332222222211111111


class MovntOrderPruneTest(unittest.TestCase):
    def check(self, name):
        m = load(name)
        for hx, op, w in [("0f2b08", "movntps", 16), ("660f2b08", "movntpd", 16),
                          ("f30f2b08", "movntss", 4), ("f20f2b08", "movntsd", 8)]:
            row = dec(m, hx)
            self.assertEqual((row.op, row.width, row.b), (op, w, ("x", 1)), hx)
        row = dec(m, "440f2b08")  # REX.R extends the xmm source
        self.assertEqual((row.op, row.size, row.b), ("movntps", 4, ("x", 9)))
        # Packed stores write all 16 bytes at an aligned address.
        for hx in ("0f2b08", "660f2b08"):
            machine = m.Machine(None)
            machine.regs[0] = m.HEAP_BASE
            machine.xmm[1] = SRC
            machine.step(dec(m, hx))
            self.assertEqual(int.from_bytes(
                machine.memory.bytes_at(m.HEAP_BASE, 16), "little"), SRC)
        # Scalar stores write only the low 4 / 8 bytes, unaligned allowed.
        machine = m.Machine(None)
        machine.regs[0] = m.HEAP_BASE + 1
        machine.xmm[1] = SRC
        machine.step(dec(m, "f30f2b08"))
        self.assertEqual(machine.memory.read(m.HEAP_BASE + 1, 4), 0x11111111)
        machine.step(dec(m, "f20f2b08"))
        self.assertEqual(machine.memory.read(m.HEAP_BASE + 1, 8),
                         0x2222222211111111)
        # Packed store to an unaligned address faults.
        machine.regs[0] = m.HEAP_BASE + 4
        with self.assertRaises(m.Halt):
            machine.step(dec(m, "0f2b08"))
        # Register destination and combined prefixes stay undecodable.
        for hx in ("0f2bca", "66f30f2b08"):
            with self.assertRaises(m.EvidenceError):
                dec(m, hx)

    def test_order_price_shape(self):
        self.check("order_price_shape_115")

    def test_prune_user_states(self):
        self.check("prune_user_states_115")


if __name__ == "__main__":
    unittest.main()
