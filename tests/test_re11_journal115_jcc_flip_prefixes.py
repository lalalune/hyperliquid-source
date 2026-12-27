import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
import re11_journal115 as mod  # noqa: E402
class Img:
    def __init__(self, raw):
        self.raw = raw
    def code(self, va, n):
        return (self.raw + b"\x90" * 16)[va - 0x1000:va - 0x1000 + n]
class T(unittest.TestCase):
    def test_prefixed_jcc_sites(self):
        raw = bytes.fromhex("2e7402" "0f8402000000" "2e0f8402000000" "7402" "c3")
        sites = mod.jcc_flip_sites(Img(raw), 0x1000, 0x1000, 0x1000 + len(raw))
        self.assertEqual(sites, [0x1001, 0x1004, 0x100b, 0x1010])
if __name__ == "__main__":
    unittest.main()
