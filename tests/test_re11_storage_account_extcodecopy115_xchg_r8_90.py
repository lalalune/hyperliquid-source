import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_n, _Stub(_n))
import re11_storage_account_extcodecopy115 as target  # noqa: E402

def _run(code):
    img = types.SimpleNamespace(code=lambda va, n: (code + b"\x90" * 32)[:n],
                                read=lambda va, n: bytes(n), section_of=lambda at: (None, None),
                                relative={}, cache={})
    mach = target.Machine(img)
    mach.regs[0] = 0x1122334455667788
    mach.regs[8] = 0x99AABBCCDDEEFF00
    mach.step(0)
    return mach.regs[0], mach.regs[8]

class XchgR8NopTests(unittest.TestCase):
    def test_rex_b_90_is_xchg_r8(self):
        self.assertEqual(_run(bytes.fromhex("4990")), (0x99AABBCCDDEEFF00, 0x1122334455667788))
        self.assertEqual(_run(bytes.fromhex("4190")), (0xDDEEFF00, 0x55667788))
        self.assertEqual(_run(bytes.fromhex("664190")), (0x112233445566FF00, 0x99AABBCCDDEE7788))
    def test_plain_nop_unchanged(self):
        for text in ("90", "4890", "f390", "6690"):
            self.assertEqual(_run(bytes.fromhex(text)), (0x1122334455667788, 0x99AABBCCDDEEFF00), text)

if __name__ == "__main__":
    unittest.main()
