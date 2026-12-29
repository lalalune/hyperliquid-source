import importlib.util, os, pathlib, unittest
TOOL = "simulate_panic_source_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_BYTES = {}
def _read_va(data, va, n):
    return _BYTES[va][:n]
_stub('artifacts', ROOT=pathlib.Path("/tmp"),
      check=lambda *a, **k: None,
      manifest_item=lambda *a, **k: {})
_stub('fde_extents', fde_extents=lambda *a, **k: (None, [], None))
_stub('freeze_snapshot_115', read_va=_read_va,
      relative_relocations=lambda data: {
          rec: m.EXCHANGE_STR[0] for rec in m.EXCHANGE_RECORDS} | {
          m.LOCUS_RECORD: m.LOCUS_STR[0]},
      direct_calls=lambda data, fn: list(m.CALLERS.get(fn, [])))
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
for _va, _hex in m.FIXED.items():
    _BYTES[_va] = bytes.fromhex(_hex)
for _rec in m.EXCHANGE_RECORDS:
    _BYTES[_rec + 8] = len(m.EXCHANGE_STR[1]).to_bytes(8, "little")
_BYTES[m.LOCUS_RECORD + 8] = len(m.LOCUS_STR[1]).to_bytes(8, "little")
_BYTES[m.EXCHANGE_STR[0]] = m.EXCHANGE_STR[1]
_BYTES[m.LOCUS_STR[0]] = m.LOCUS_STR[1]

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.bind(b"x", [])
    def test_control(self):
        result = m.bind(b"x", [{"start": 0, "end": 1}])
        self.assertFalse(result["gates_changed"])
        self.assertEqual(
            len(result["exchange_visitors"]["functions"]), 3)

if __name__ == "__main__":
    unittest.main()
