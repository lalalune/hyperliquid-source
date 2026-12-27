import importlib.util
import pathlib
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"
ENTRY = 0x1000


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Image:
    def __init__(self, code):
        self.cache = {}
        self.code = code

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n].ljust(n, b"\x90")


DST = bytes([0, 1, 2, 0x7F, 0x80, 0xFF, 0x10, 0x20,
             5, 5, 9, 0x40, 0x00, 0xFE, 0x33, 0x99])
SRC = bytes([0, 2, 1, 0x80, 0x7F, 0x01, 0x10, 0x21,
             6, 5, 10, 0x3F, 0x01, 0xFF, 0x22, 0x99])
# Per-lane max(dst-src, 0): underflowing lanes saturate to zero.
WANT = bytes([0, 0, 1, 0, 1, 0xFE, 0, 0,
              0, 0, 0, 1, 0, 0, 0x11, 0])


class PsubusbHip3Test(unittest.TestCase):
    def check(self, name):
        m = load(name)
        ins = m.decode(Image(bytes.fromhex("660fd8ca")), ENTRY)
        self.assertEqual((ins.op, ins.reg, ins.rm, ins.length),
                         ("psubusb", 1, ("reg", 2), 4))
        ins = m.decode(Image(bytes.fromhex("66450fd8ca")), ENTRY)
        self.assertEqual((ins.reg, ins.rm, ins.length), (9, ("reg", 10), 5))
        # Register form executes with saturation, flags untouched.
        machine = m.Machine(Image(bytes.fromhex("660fd8ca") + b"\xc3"), {})
        machine.xmm[1] = int.from_bytes(DST, "little")
        machine.xmm[2] = int.from_bytes(SRC, "little")
        machine.zf = machine.cf = True
        machine.run(ENTRY)
        self.assertEqual(machine.xmm[1], int.from_bytes(WANT, "little"))
        self.assertTrue(machine.zf and machine.cf)
        # Memory form: psubusb xmm1, [rcx] at a 16-byte aligned address.
        machine = m.Machine(Image(bytes.fromhex("660fd809") + b"\xc3"), {})
        machine.regs[1] = 0x10000000
        machine.store(0x10000000, int.from_bytes(SRC, "little"), 16)
        machine.xmm[1] = int.from_bytes(DST, "little")
        machine.run(ENTRY)
        self.assertEqual(machine.xmm[1], int.from_bytes(WANT, "little"))
        # Unaligned m128 source faults like PADDQ's.
        machine = m.Machine(Image(bytes.fromhex("660fd809") + b"\xc3"), {})
        machine.regs[1] = 0x10000001
        machine.xmm[1] = int.from_bytes(DST, "little")
        with self.assertRaises(m.Reject):
            machine.run(ENTRY)
        # The 66h prefix is mandatory: MMX/F2/F3 forms stay refused,
        # and PADDQ (66 0F D4) is unchanged.
        for raw in ("0fd8ca", "f20fd8ca", "f30fd8ca", "f3660fd8ca",
                    "66f30fd8ca"):
            with self.assertRaises(m.Reject):
                m.decode(Image(bytes.fromhex(raw)), ENTRY)
        ins = m.decode(Image(bytes.fromhex("660fd4ca")), ENTRY)
        self.assertEqual(ins.op, "paddq")

    def test_hip3_disabled(self):
        self.check("hip3_disabled_state_codec_115")

    def test_hip3_limits(self):
        self.check("hip3_limits_schema_codec_115")


if __name__ == "__main__":
    unittest.main()
