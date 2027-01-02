import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DivUndefFlagsTests(unittest.TestCase):
    def test_consensus_timeout_flow(self):
        # CF/OF/SF/ZF/PF are architecturally undefined after div: they
        # must be poisoned to None and every raw condition code 0-15
        # must halt instead of consuming stale values.
        mod = load("consensus_timeout_flow", "node115_consensus_timeout_flow.py")
        for hexcode in ("48f7f1", "f6f1"):  # div rcx / div cl
            m = object.__new__(mod.Machine)
            m.regs = [0] * 16
            m.regs[0], m.regs[1] = 12, 4  # rax dividend, rcx divisor
            m.intercepts = {}
            m.cf = m.of = m.sf = m.zf = m.pf = True  # stale definite values
            code = bytes.fromhex(hexcode)
            m.step(mod.decode(lambda va, n: code + bytes(16), 0x1000))
            self.assertEqual((m.cf, m.of, m.sf, m.zf, m.pf),
                             (None, None, None, None, None), hexcode)
            for cc in range(16):
                with self.assertRaises(mod.Halt, msg=f"{hexcode} cc={cc}"):
                    m.condition(cc)
        # A following cmp rax, rax (48 39 c0) redefines all flags.
        m = object.__new__(mod.Machine)
        m.regs = [0] * 16
        m.regs[0], m.regs[1] = 12, 4
        m.intercepts = {}
        m.cf = m.of = m.sf = m.zf = m.pf = True
        for hexcode in ("48f7f1", "4839c0"):
            code = bytes.fromhex(hexcode)
            m.step(mod.decode(lambda va, n: code + bytes(16), 0x1000))
        self.assertEqual((m.cf, m.of, m.sf, m.zf, m.pf),
                         (False, False, False, True, True))
        self.assertIsInstance(m.condition(4), bool)

    def test_transport_peer_count(self):
        mod = load("transport_peer_count", "transport_peer_count_115.py")
        for hexcode in ("48f7f1", "f6f1"):  # div rcx / div cl
            m = object.__new__(mod.Machine)
            m.regs = [0] * 16
            m.regs[0], m.regs[1] = 12, 4
            m.f = dict(c=1, z=1, s=1, o=1, p=1)  # stale definite values
            code = bytes.fromhex(hexcode) + bytes(16)
            m.step(mod.decode(code, 0x1000, 0x1000))
            self.assertEqual(m.f, dict(c=None, z=None, s=None, o=None, p=None),
                             hexcode)
            for cc in mod.CC:
                with self.assertRaises(mod.Fault, msg=f"{hexcode} cc={cc}"):
                    m.cond(cc)
        # A following cmp rax, rax redefines all flags.
        m = object.__new__(mod.Machine)
        m.regs = [0] * 16
        m.regs[0], m.regs[1] = 12, 4
        m.f = dict(c=1, z=1, s=1, o=1, p=1)
        for hexcode in ("48f7f1", "4839c0"):
            code = bytes.fromhex(hexcode) + bytes(16)
            m.step(mod.decode(code, 0x1000, 0x1000))
        self.assertEqual(m.f, dict(c=0, z=1, s=0, o=0, p=1))
        self.assertEqual(m.cond("e"), 1)


if __name__ == "__main__":
    unittest.main()
