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
import re009_state_export_nil_struct_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_prefixed_jcc_sites(self):
        rows = [(0x1000, {"bytes": bytes.fromhex("2e7402")}),
                (0x1003, {"bytes": bytes.fromhex("2e0f8402000000")}),
                (0x100a, {"bytes": bytes.fromhex("7402")}),
                (0x100c, {"bytes": bytes.fromhex("0f8402000000")})]
        mod.BODIES = {"body": 0x1000}
        mod.sweep_body = lambda image, va: (0x1012, rows)
        sites = mod.byte_sites(None, [{"name": "body", "start": 0x1000}])
        self.assertEqual(sites, [("body", 0x1000, 0x1001, 0x75),
                                 ("body", 0x1003, 0x1005, 0x85),
                                 ("body", 0x100a, 0x100a, 0x75),
                                 ("body", 0x100c, 0x100d, 0x85)])
if __name__ == "__main__":
    unittest.main()
