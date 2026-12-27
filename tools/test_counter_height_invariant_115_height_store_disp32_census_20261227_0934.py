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
_spec = importlib.util.spec_from_file_location("counter_height_invariant_115", HERE / "counter_height_invariant_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def _stores(self, hx):
        code = bytes.fromhex(hx)
        target.text = lambda data: (0x1000, code)
        return target.height_stores(b"x", 0x1000, 0x2000)
    def test_disp32_form_counted(self):
        self.assertEqual(self._stores("48898028000000"), [0x1000])
        self.assertEqual(self._stores("49898528000000"), [0x1000])  # [r13+0x28]
        self.assertEqual(self._stores("48894028"), [0x1000])  # disp8 control
    def test_frame_and_other_disp_excluded(self):
        self.assertEqual(self._stores("48898528000000"), [])  # [rbp+0x28]
        self.assertEqual(self._stores("48898029000000"), [])

if __name__ == "__main__":
    unittest.main()
