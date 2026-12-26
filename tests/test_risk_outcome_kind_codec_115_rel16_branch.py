import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_n, _Stub(_n))
import risk_outcome_kind_codec_115 as target  # noqa: E402

def _decode(code, va):
    img = types.SimpleNamespace(cache={}, read=lambda a, n: (code + b"\x90" * 32)[:n])
    ins = target.decode(img, va)
    return ins.length, ins.target

class Rel16BranchTests(unittest.TestCase):
    VA = 0x12340000
    def test_rel16_near_branch(self):
        # 66h operand-size near call/jmp/jcc take a rel16 displacement and
        # truncate the target RIP to 16 bits (objdump: callw/jmpw/je).
        for text, length, dest in (
            ("66e81000", 4, 0x14),
            ("66e9f0ff", 4, 0xFFF4),
            ("660f821000", 5, 0x15),
        ):
            self.assertEqual(_decode(bytes.fromhex(text), self.VA), (length, dest), text)
    def test_rel32_forms_unchanged(self):
        for text, length, dest in (
            ("e810000000", 5, self.VA + 0x15),
            ("6648e810000000", 7, self.VA + 0x17),
            ("0f8210000000", 6, self.VA + 0x16),
            ("66eb10", 3, self.VA + 0x13),
        ):
            self.assertEqual(_decode(bytes.fromhex(text), self.VA), (length, dest), text)

if __name__ == "__main__":
    unittest.main()
