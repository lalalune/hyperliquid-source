import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_n)
    _m.sections = lambda data: []
    _m.eh_frame_records = lambda *a: []
    sys.modules.setdefault(_n, _m)
MODULES = ['evm_l1_to_evm_transfer_115', 'evm_tx_rmp_structs_115', 're015_rmp_vecdeque_u64_115']
MOVSD = ['evm_l1_to_evm_transfer_115', 'evm_tx_rmp_structs_115', 're015_rmp_vecdeque_u64_115']
PATTERN = bytes(range(256)) * 4

def run(name, code, xmm=None):
    m = importlib.import_module(name)
    img = types.SimpleNamespace(
        code=lambda va, n: (code + b"\x90" * 16)[:n],
        read=lambda a, s: bytes(s),
        section_of=lambda at: (None,), relative={})
    mach = m.Machine(img)
    buf = mach.add_region(0x100000, 0x1000, PATTERN)
    mach.regs[0] = 0x100000
    for i, v in (xmm or {}).items():
        mach.xmm[i] = v
    mach.step(0x400000)
    return mach, bytes(buf[:32])

class T(unittest.TestCase):
    def test_movss_movsd_width(self):
        for name in MODULES:
            with self.subTest(name=name):
                # F3 0F 11 00 movss [rax], xmm0 stores 4 bytes only.
                _, buf = run(name, b"\xf3\x0f\x11\x00",
                             {0: (0x1122334455667788 << 64) | 0xAABBCCDD})
                self.assertEqual(buf[:4], bytes.fromhex("ddccbbaa"))
                self.assertEqual(buf[4:16], PATTERN[4:16])
                # F3 0F 11 C1 movss xmm1, xmm0 merges the low dword.
                mach, _ = run(name, b"\xf3\x0f\x11\xc1",
                              {0: (0xBEEF << 64) | 0x3333333344444444,
                               1: (0xDEAD << 64) | 0x1111111122222222})
                self.assertEqual(mach.xmm[1],
                                 (0xDEAD << 64) | 0x1111111144444444)
                if name not in MOVSD:
                    continue
                # F2 0F 10 00 movsd xmm0, [rax] loads 8 bytes, zeroes rest.
                mach, _ = run(name, b"\xf2\x0f\x10\x00",
                              {0: (0xDEAD << 64) | 1})
                self.assertEqual(mach.xmm[0], 0x0706050403020100)
                # F2 0F 11 00 movsd [rax], xmm0 stores 8 bytes only.
                _, buf = run(name, b"\xf2\x0f\x11\x00",
                             {0: (0x1122334455667788 << 64) | 0xAABBCCDD00112233})
                self.assertEqual(buf[:8], bytes.fromhex("33221100ddccbbaa"))
                self.assertEqual(buf[8:16], PATTERN[8:16])
                # F2 0F 10 C1 movsd xmm0, xmm1 keeps bits 127:64.
                mach, _ = run(name, b"\xf2\x0f\x10\xc1",
                              {0: (0xDEAD << 64) | 0x1111111122222222,
                               1: (0xBEEF << 64) | 0x3333333344444444})
                self.assertEqual(mach.xmm[0],
                                 (0xDEAD << 64) | 0x3333333344444444)
if __name__ == "__main__":
    unittest.main()
