import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_n)
    _m.sections = lambda data: []
    _m.eh_frame_records = lambda *a: []
    sys.modules.setdefault(_n, _m)
MODULES = ['re015_btreeset_u32_115', 're015_rmp_seq_newtype_115', 're015_rmp_vecdeque_u64_115', 're015_rmp_write_uint_b_115']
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
    def test_mmx_bare_forms_rejected_xmm_forms_ok(self):
        # Plain 0F6F/7F/74/DB/D7/EF are 64-bit MMX forms, not the
        # 128-bit XMM forms (66 movdqa/pcmpeqb/pand/pmovmskb/pxor,
        # F3 movdqu); executing them on xmm is wrong.
        bare = [b"\x0f\x6f\xc1", b"\x0f\x7f\xc1", b"\x0f\x74\xc1",
                b"\x0f\xdb\xc1", b"\x0f\xd7\xc1", b"\x0f\xef\xc1",
                b"\xf2\x0f\x6f\xc1", b"\xf3\x0f\x74\xc1"]
        good = [b"\x66\x0f\x6f\xc1", b"\xf3\x0f\x6f\xc1",
                b"\x66\x0f\x7f\xc1", b"\xf3\x0f\x7f\xc1",
                b"\x66\x0f\x74\xc1", b"\x66\x0f\xdb\xc1",
                b"\x66\x0f\xd7\xc1", b"\x66\x0f\xef\xc1"]
        for name in MODULES:
            m = importlib.import_module(name)
            for code in bare:
                with self.subTest(name=name, code=code.hex()):
                    with self.assertRaises(m.ToolError):
                        run(name, code, {0: 0xFF, 1: 0x0F})
            for code in good:
                with self.subTest(name=name, code=code.hex()):
                    run(name, code, {0: 0xFF, 1: 0x0F})
            # 66 0F6F C1 movdqa xmm0, xmm1 copies all 16 bytes.
            mach, _ = run(name, b"\x66\x0f\x6f\xc1", {1: (1 << 127) | 5})
            self.assertEqual(mach.xmm[0], (1 << 127) | 5)
if __name__ == "__main__":
    unittest.main()
