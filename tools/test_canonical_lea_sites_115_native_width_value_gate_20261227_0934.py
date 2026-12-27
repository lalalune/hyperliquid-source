import importlib.util, pathlib, sys, types, unittest
HERE = pathlib.Path(__file__).resolve().parent
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("artifacts", "freeze_snapshot_115", "fde_extents", "elf_index"):
    sys.modules.setdefault(_n, _Stub(_n))
if isinstance(sys.modules.get("artifacts"), _Stub):
    sys.modules["artifacts"].ROOT = pathlib.Path("/tmp")
if isinstance(sys.modules.get("freeze_snapshot_115"), _Stub):
    sys.modules["freeze_snapshot_115"].TARGET = pathlib.Path("/tmp")
    sys.modules["freeze_snapshot_115"].SHA256 = "x"
    sys.modules["freeze_snapshot_115"].RELATIVE = "x"
_spec = importlib.util.spec_from_file_location("canonical_lea_sites_115", HERE / "canonical_lea_sites_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_value_wraps_qword(self):
        out, val = {}, {"value": 0}
        chain = {1: {"flag48": True, "v30": 2**64 + 5, "v40": 0, "next": None, "slot24": None}}
        target.emulated_slot24(chain, 1, out, val, [])
        self.assertEqual(val["value"], 5)
    def test_site_b_gate_native_width(self):
        base = {"b270": 256, "b271": 259, "x438": 1, "x1068": 0x100, "x1060": 0, "b10e0": 512}
        self.assertTrue(target.site_b_gate(base))
        self.assertFalse(target.site_b_gate(dict(base, x438=2**64)))

if __name__ == "__main__":
    unittest.main()
