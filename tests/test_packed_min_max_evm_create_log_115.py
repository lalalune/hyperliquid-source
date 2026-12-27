import importlib.util
import pathlib
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeImage:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return self._code.ljust(size, b"\x90")


def run(module, code, xmm1, xmm2):
    machine = module.Machine(FakeImage(code))
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.step(0x1000)
    return machine


class PackedMinMaxTest(unittest.TestCase):
    def check(self, module):
        # Decode: reg, mem and REX-extended forms.
        for hexcode, op in [("660fdaca", 0x0FDA), ("660fdeca", 0x0FDE),
                            ("660feaca", 0x0FEA), ("660feeca", 0x0FEE)]:
            form = module.decode(bytes.fromhex(hexcode), 0x1000)
            self.assertEqual((form["op"], form["len"], form["reg"], form["rm"]),
                             (op, 4, 1, ("r", 2)))
        form = module.decode(bytes.fromhex("660fea08"), 0x1000)
        self.assertEqual(form["rm"][0], "m")
        form = module.decode(bytes.fromhex("66450fdeca"), 0x1000)
        self.assertEqual((form["reg"], form["rm"]), (9, ("r", 10)))
        # Unsigned bytes: 0x80 > 0x7f, 0xff > 0x00.
        a = int.from_bytes(bytes([0x80, 0x00, 0xFF, 0x10] * 4), "little")
        b = int.from_bytes(bytes([0x7F, 0x01, 0x00, 0x10] * 4), "little")
        m = run(module, bytes.fromhex("660fdaca"), a, b)  # pminub
        self.assertEqual(m.xmm[1], int.from_bytes(bytes([0x7F, 0x00, 0x00, 0x10] * 4), "little"))
        m = run(module, bytes.fromhex("660fdeca"), a, b)  # pmaxub
        self.assertEqual(m.xmm[1], int.from_bytes(bytes([0x80, 0x01, 0xFF, 0x10] * 4), "little"))
        # Signed words: -1 < 1, -32768 < 32767.
        def words(ws):
            return int.from_bytes(b"".join((w & 0xFFFF).to_bytes(2, "little") for w in ws), "little")
        m = run(module, bytes.fromhex("660feaca"), words([-1, 5, -32768, 0] * 2),
                words([1, -5, 32767, 0] * 2))  # pminsw
        self.assertEqual(m.xmm[1], words([-1, -5, -32768, 0] * 2))
        m = run(module, bytes.fromhex("660feeca"), words([-1, 5, -32768, 0] * 2),
                words([1, -5, 32767, 0] * 2))  # pmaxsw
        self.assertEqual(m.xmm[1], words([1, 5, 32767, 0] * 2))
        # Memory form (aligned m128) and non-66 MMX form refused.
        machine = module.Machine(FakeImage(bytes.fromhex("660fea08")))
        machine.add_region(0x20000, 0x100)
        machine.store(0x20000, 16, words([3] * 8))
        machine.regs[0] = 0x20000
        machine.xmm[1] = words([9] * 8)
        machine.step(0x1000)
        self.assertEqual(machine.xmm[1], words([3] * 8))
        with self.assertRaises(Exception):
            run(module, bytes.fromhex("0feaca"), a, b)

    def test_evm_create_opcodes(self):
        self.check(load("evm_create_opcodes_115"))

    def test_evm_log_opcodes(self):
        self.check(load("evm_log_opcodes_115"))


if __name__ == "__main__":
    unittest.main()
