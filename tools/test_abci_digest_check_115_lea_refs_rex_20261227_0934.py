import pathlib, sys, types, unittest, struct
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        if name == "ROOT":
            return pathlib.Path("/tmp")
        if name == "TARGET":
            return pathlib.Path("/tmp/x")
        if name == "SHA256":
            return "0" * 64
        if name == "RELATIVE":
            return "x"
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "artifacts", "freeze_snapshot_115"):
    sys.modules.setdefault(_n, _Stub(_n))
import abci_digest_check_115 as target
def _lea(rex, site, dest):
    if rex is None:
        return b"\x8d\x05" + struct.pack("<i", dest - (site + 6))
    return bytes([rex]) + b"\x8d\x05" + struct.pack("<i", dest - (site + 7))
CODE = (_lea(0x49, 0x1000, 0x2000) + _lea(None, 0x1007, 0x2000)
        + _lea(0x48, 0x100d, 0x2000) + _lea(0x4d, 0x1014, 0x2000))
target.text = lambda data: (0x1000, data)
class T(unittest.TestCase):
    def test_all_rex_forms_counted(self):
        self.assertEqual(target.lea_refs(CODE, 0x2000), [0x1000, 0x1007, 0x100d, 0x1014])
if __name__ == "__main__":
    unittest.main()
