import importlib, pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_n)
    _m.sections = lambda data: []
    _m.eh_frame_records = lambda *a: []
    sys.modules.setdefault(_n, _m)
MODULES = ['evm_keccak_ripemd_115', 're007_oracle_sum_115']

def run(name, code, xmm=None):
    m = importlib.import_module(name)
    ins = m.decode(lambda va, n: (code + b"\x90" * 16)[:n], 0)
    mach = m.Machine.__new__(m.Machine)
    mach.regs = [0x100000] + [0] * 15
    mach.xmm = [0] * 16
    for i, v in (xmm or {}).items():
        mach.xmm[i] = v
    mach.memory = types.SimpleNamespace(
        read=lambda a, w: 0x1122334455667788 & ((1 << (8 * w)) - 1),
        write=lambda a, w, v: None, bytes_at=lambda a, n: bytes(n))
    mach.step(ins)
    return ins, mach

def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

class T(unittest.TestCase):
    def test_last_rep_prefix_wins(self):
        for name in MODULES:
            with self.subTest(name=name):
                # F2 F3 0F 58 C1 is addss (last prefix F3): 1.5f + 2.25f,
                # only the low dword changes.
                ins, mach = run(name, b"\xf2\xf3\x0f\x58\xc1",
                                {0: (0xDEAD << 64) | 0x3FC00000,
                                 1: 0x40100000})
                self.assertEqual(ins.op, "addss")
                self.assertEqual(mach.xmm[0], (0xDEAD << 64) | 0x40700000)
                # F3 F2 0F 58 C1 is addsd (last prefix F2).
                ins, mach = run(name, b"\xf3\xf2\x0f\x58\xc1",
                                {0: f64(1.5), 1: f64(2.25)})
                self.assertEqual(ins.op, "addsd")
                self.assertEqual(mach.xmm[0], f64(3.75))
                # F2 F3 0F 10 00 is a 4-byte movss load (rest zeroed);
                # F3 F2 0F 10 00 is an 8-byte movsd load.
                ins, mach = run(name, b"\xf2\xf3\x0f\x10\x00",
                                {0: (0xDEAD << 64) | 1})
                self.assertEqual((ins.op, mach.xmm[0]), ("movss", 0x55667788))
                ins, mach = run(name, b"\xf3\xf2\x0f\x10\x00",
                                {0: (0xDEAD << 64) | 1})
                self.assertEqual((ins.op, mach.xmm[0]),
                                 ("movsd", 0x1122334455667788))
if __name__ == "__main__":
    unittest.main()
