"""PUNPCKLWD/PUNPCKLDQ (66 0F 61/62) in the json-pretty-writers and
hash-signature-record #115 evaluators: interleave the low four words /
two dwords of destination and source, destination lane first."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


J = load("json_pretty_writers_115")
H = load("hash_signature_record_115")


class Img:
    def __init__(self, code):
        self.data = code + b"\xc3" + b"\x90" * 64
        self.text_va = 0x1000
        self.text_off = 0
        self.text_size = len(self.data)
        self.cache = {}
        self.slots = {J.SLOT_ESC: 0x5000, J.SLOT_HEX: 0x5008}

    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = cpu.decode(self.data, va - 0x1000, va)
        return self.cache[va]

    def read_only(self, va):
        return None


def machine(mod, code, dest=bytes(range(16)), src=bytes(range(16, 32))):
    img = Img(code)
    m = J.Emu(img, {}) if mod is J else H.Machine(img, None, {})
    m.pc = 0x1000
    m.xmm[0] = dest
    m.xmm[1] = dest
    m.xmm[2] = src
    m.xmm[9] = dest
    m.flags = [0, 1, 0, 1, 0]
    m.set_reg(3, 0x2000)  # rbx
    for i in range(32):
        m.store(0x2000 + i, 1, 0x40 + i)
    return m


class Punpckl(unittest.TestCase):
    def both(self, code, **kw):
        out = []
        for mod in (J, H):
            m = machine(mod, bytes.fromhex(code), **kw)
            m.step()
            out.append(m)
        return out

    def test_register_forms(self):
        for m in self.both("660f61ca"):  # punpcklwd xmm1, xmm2
            self.assertEqual(m.xmm[1].hex(), "00011011020312130405141506071617")
            self.assertEqual(m.flags, [0, 1, 0, 1, 0])
        for m in self.both("660f62ca"):  # punpckldq xmm1, xmm2
            self.assertEqual(m.xmm[1].hex(), "00010203101112130405060714151617")
            self.assertEqual(m.flags, [0, 1, 0, 1, 0])

    def test_memory_and_rex(self):
        for m in self.both("660f6103"):  # punpcklwd xmm0, [rbx]
            self.assertEqual(m.xmm[0].hex(), "00014041020342430405444506074647")
        for m in self.both("66440f62ca"):  # punpckldq xmm9, xmm2 (REX.R)
            self.assertEqual(m.xmm[9].hex(), "00010203101112130405060714151617")

    def test_self_source_and_unknown(self):
        for m in self.both("660f61c9"):  # punpcklwd xmm1, xmm1
            self.assertEqual(m.xmm[1].hex(), "00010001020302030405040506070607")
        for m in self.both("660f61ca", src=None):
            self.assertIsNone(m.xmm[1])
        for m in self.both("660f62ca", dest=None):
            self.assertIsNone(m.xmm[1])

    def test_refusals(self):
        # No mandatory 66h (MMX form) and F2/F3 forms stay unmodelled;
        # lock prefix is refused; unaligned m128 faults.
        for code in ("0f61ca", "f20f61ca", "f30f62ca", "f0660f61ca"):
            for mod in (J, H):
                m = machine(mod, bytes.fromhex(code))
                with self.assertRaises(Exception):
                    m.step()
        for mod in (J, H):
            m = machine(mod, bytes.fromhex("660f615b01"))  # punpcklwd xmm3, [rbx+1]
            with self.assertRaises(Exception):
                m.step()


if __name__ == "__main__":
    unittest.main()
