import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ledger_maps_115  # noqa: E402
import ledger_push_115  # noqa: E402

MODULES = (ledger_maps_115, ledger_push_115)
U64 = (1 << 64) - 1


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode_one(data, 0, 0)


def pack(dwords):
    lo = (dwords[0] & 0xFFFFFFFF) | ((dwords[1] & 0xFFFFFFFF) << 32)
    hi = (dwords[2] & 0xFFFFFFFF) | ((dwords[3] & 0xFFFFFFFF) << 32)
    return [lo, hi]


def run(module, dst, src):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [[0, 0] for _ in range(16)]
    machine.xmm[1] = pack(dst)
    machine.xmm[2] = pack(src)
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.do_sse(decode(module, "660f3828ca"))  # pmuldq xmm1, xmm2
    return machine


class PmuldqTests(unittest.TestCase):
    def test_decode_register_memory_and_extended(self):
        for module in MODULES:
            row = decode(module, "660f3828ca")
            self.assertEqual((row.op, row.size, row.width, row.ops),
                             ("pmuldq", 5, 128, (("x", 1), ("x", 2))))
            row = decode(module, "660f382818")  # pmuldq xmm3, [rax]
            self.assertEqual((row.op, row.size, row.ops[0]), ("pmuldq", 5, ("x", 3)))
            self.assertEqual(row.ops[1][0], "m")
            row = decode(module, "66450f3828ca")  # REX.R + REX.B
            self.assertEqual((row.size, row.ops), (6, (("x", 9), ("x", 10))))
            # The 66 prefix is mandatory; bare/F2/F3 0F 38 28 is not PMULDQ,
            # and other 0F 38 opcodes stay unlisted.
            for bad in ("0f3828ca", "f20f3828ca", "f3660f3828ca", "660f3829ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_even_signed_dword_lanes(self):
        for module in MODULES:
            # Odd lanes (999/888, 7/9) are ignored; flags untouched.
            machine = run(module, [-3, 999, 0x40000000, 7], [5, 888, -2, 9])
            self.assertEqual(machine.xmm[1], [-15 & U64, -0x80000000 & U64])
            self.assertTrue(machine.cf and machine.zf and machine.sf
                            and machine.of and machine.pf)
            # INT_MIN * -1 widens past 32 bits; zero lane stays zero.
            machine = run(module, [-0x80000000, 1, 0, 1], [-1, 1, 12345, 1])
            self.assertEqual(machine.xmm[1], [0x80000000, 0])
            # Negative * negative is positive.
            machine = run(module, [-6, 0, -7, 0], [-7, 0, 6, 0])
            self.assertEqual(machine.xmm[1], [42, -42 & U64])


if __name__ == "__main__":
    unittest.main()
