import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.df = False
    return machine

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

class AesencTests(unittest.TestCase):
    def _bytes(self, hex_text):
        return int.from_bytes(bytes.fromhex(hex_text), "little")

    def test_aesenc_round(self):
        machine = make()
        machine.xmm[1] = self._bytes(
            "00112233445566778899aabbccddeeff")
        machine.xmm[2] = self._bytes(
            "000102030405060708090a0b0c0d0e0f")
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0xDC, 0xCA]), 0x1000)
        self.assertEqual(row.op, "aesenc")
        machine.step(row)
        self.assertEqual(machine.xmm[1], self._bytes(
            "6378e4daf062fd71a50f36ffdee684ac"))

    def test_aesenclast_and_aesdeclast_inverse(self):
        machine = make()
        plain = self._bytes("00112233445566778899aabbccddeeff")
        machine.xmm[1] = plain
        machine.xmm[2] = self._bytes(
            "000102030405060708090a0b0c0d0e0f")
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0xDD, 0xCA]), 0x1000)
        self.assertEqual(row.op, "aesenclast")
        machine.step(row)
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0xDF, 0xCA]), 0x1000)
        self.assertEqual(row.op, "aesdeclast")
        machine.step(row)
        self.assertEqual(machine.xmm[1], plain)

    def test_aesimc_decodes(self):
        machine = make()
        machine.xmm[2] = self._bytes(
            "000102030405060708090a0b0c0d0e0f")
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0xDB, 0xCA]), 0x1000)
        self.assertEqual(row.op, "aesimc")
        machine.step(row)
        self.assertNotEqual(machine.xmm[1], machine.xmm[2])

if __name__ == "__main__":
    unittest.main()
