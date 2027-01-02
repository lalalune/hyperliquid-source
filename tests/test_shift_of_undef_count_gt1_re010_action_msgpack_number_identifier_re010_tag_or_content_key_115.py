import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ('re010_action_msgpack_number_identifier', 're010_tag_or_content_key')
OPS = (('rol',), ('rol',))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + "_115.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def machine(self, mod):
        cls = getattr(mod, 'Machine', None) or mod.World
        m = cls.__new__(cls)
        m.r = [0] * 16
        m.x = [bytes(16)] * 16
        m.flags = dict(z=0, c=0, s=0, o=1, p=0)
        return m

    def ins(self, mod, op, count):
        ins = mod.Insn()
        ins.va, ins.size, ins.op, ins.a, ins.b, ins.w = 0, 3, op, ("r", 0), count, 64
        ins.raw, ins.rel = b"", None
        return ins

    def check(self, mod, ops):
        for op in ops:
            # Masked count 2: OF is undefined, poisoned to None, and every
            # OF-reading raw condition code must halt.
            m = self.machine(mod)
            m.r[0] = 0x8000_0000_0000_0001
            m.step(self.ins(mod, op, 2), 3)
            self.assertIsNone(m.flags["o"], op)
            for cc in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Fault, msg=f"{op} cc={cc}"):
                    m.cond(cc)
            # Masked count 1 (65 -> 1): OF stays defined.
            m = self.machine(mod)
            m.r[0] = 0x8000_0000_0000_0001
            m.step(self.ins(mod, op, 65), 3)
            self.assertIn(m.flags["o"], (0, 1), op)
            for cc in (0, 1, 12, 13, 14, 15):
                self.assertIsInstance(m.cond(cc), bool)
            # Masked count 0 (64 -> 0): flags are preserved.
            m = self.machine(mod)
            m.r[0] = 0x8000_0000_0000_0001
            m.flags = dict(z=1, c=1, s=1, o=1, p=0)
            m.step(self.ins(mod, op, 64), 3)
            self.assertEqual(m.flags["o"], 1, op)
            self.assertEqual(m.flags["c"], 1, op)

    def test_a(self):
        self.check(load(TOOLS[0]), OPS[0])
    def test_b(self):
        # re010_tag_or_content_key already poisons OF to None on every
        # modelled rol (conservative: rotate flags are never read in its
        # body, CF too); the fix is the cond() guard, so every
        # OF-reading raw condition code must halt with Fault instead
        # of crashing with TypeError on c | z while building the
        # flag list in cond().
        mod = load(TOOLS[1])
        for count in (2, 65, 64):
            m = self.machine(mod)
            m.r[0] = 0x8000_0000_0000_0001
            m.step(self.ins(mod, 'rol', count), 3)
            self.assertIsNone(m.flags["o"])
            for cc in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Fault, msg=f"count={count} cc={cc}"):
                    m.cond(cc)


if __name__ == "__main__":
    unittest.main()
