import importlib.util
import pathlib
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pack(lanes):
    raw = b"".join((x & 0xFFFF).to_bytes(2, "little") for x in lanes)
    return [int.from_bytes(raw[:8], "little"), int.from_bytes(raw[8:], "little")]


DST = [0x4000, 0xC000, 0x7FFF, 0x8000, 0xFFFF, 0x1234, 0x0000, 0x4001]
SRC = [0x4000, 0x4000, 0x7FFF, 0x8000, 0x7FFF, 0x1000, 0x7FFF, 0xFFFF]
# Bits 31:16 of each signed 16x16 product, e.g. 0x4000*0x4000 -> 0x1000,
# (-0x4000)*0x4000 -> 0xF000, (-32768)*(-32768) -> 0x4000, (-1)*0x7FFF -> 0xFFFF.
WANT = [0x1000, 0xF000, 0x3FFF, 0x4000, 0xFFFF, 0x0123, 0x0000, 0xFFFF]


class PmulhwLedgerTest(unittest.TestCase):
    def check(self, name):
        m = load(name)
        ins = m.decode_one(bytes.fromhex("660fe5ca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.ops),
                         ("pmulhw", 4, (("x", 1), ("x", 2))))
        ins = m.decode_one(bytes.fromhex("66450fe5ca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.ops, (("x", 9), ("x", 10)))
        machine = m.Machine(None, [])
        machine.xmm[1] = pack(DST)
        machine.xmm[2] = pack(SRC)
        machine.cf = machine.zf = True
        machine.do_sse(m.decode_one(bytes.fromhex("660fe5ca") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], pack(WANT))
        self.assertTrue(machine.cf and machine.zf)
        # Memory form: pmulhw xmm1, [rax]
        machine = m.Machine(None, [])
        arena = machine.arena(0x100, strict=False)
        machine.regs[0] = arena.base
        lo, hi = pack(SRC)
        machine.store(arena.base, 8, lo)
        machine.store(arena.base + 8, 8, hi)
        machine.xmm[1] = pack(DST)
        machine.do_sse(m.decode_one(bytes.fromhex("660fe508") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], pack(WANT))
        # The 66h prefix is mandatory: MMX/F2/F3 forms stay refused,
        # and PMULLW (66 0F D5) is unchanged.
        for raw in ("0fe5ca", "f20fe5ca", "f30fe5ca"):
            with self.assertRaises(m.EvidenceError):
                m.decode_one(bytes.fromhex(raw) + b"\x90" * 8, 0, 0x1000)
        ins = m.decode_one(bytes.fromhex("660fd5ca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.op, "pmullw")

    def test_ledger_maps(self):
        self.check("ledger_maps_115")

    def test_ledger_push(self):
        self.check("ledger_push_115")


if __name__ == "__main__":
    unittest.main()
