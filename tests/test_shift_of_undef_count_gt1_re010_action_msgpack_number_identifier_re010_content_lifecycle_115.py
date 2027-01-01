import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}_115.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mods = [load("re010_action_msgpack_number_identifier"), load("re010_content_lifecycle")]
OPS = (('rol',), ('rol', 'shl'))
OF_CODES = (0, 1, 12, 13, 14, 15)


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def machine(self, mod):
        cls = getattr(mod, "Machine", None) or mod.World
        m = cls.__new__(cls)
        m.r = [0] * 16
        m.flags = dict(z=0, c=0, s=0, o=1, p=1)
        return m

    def shift(self, mod, m, op, count):
        m.r[0] = 0x4000_0000_0000_0001
        ins = mod.Insn()
        ins.va, ins.size, ins.op, ins.w = 0, 1, op, 64
        ins.a, ins.b, ins.rel = ("r", 0), count, None
        m.step(ins, 1)

    def check(self, mod, ops):
        for op in ops:
            m = self.machine(mod)
            self.shift(mod, m, op, 2)
            self.assertIsNone(m.flags["o"], op)
            for cc in OF_CODES:
                with self.assertRaises(mod.Fault, msg=f"{op} cc={cc}"):
                    m.cond(cc)
            m = self.machine(mod)
            self.shift(mod, m, op, 65)  # masked to 1: OF defined
            self.assertIn(m.flags["o"], (0, 1), op)
            for cc in OF_CODES:
                self.assertIsInstance(m.cond(cc), bool)
            m = self.machine(mod)
            self.shift(mod, m, op, 64)  # masked to 0: flags preserved
            self.assertEqual(m.flags["o"], 1, op)

    def test_a(self):
        self.check(mods[0], OPS[0])

    def test_b(self):
        self.check(mods[1], OPS[1])


if __name__ == "__main__":
    unittest.main()
