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
import registry_create_115  # noqa: E402,F401
import system_clock_dispatch_115 as mod  # noqa: E402
class Obj:
    def __init__(self): self.destroyed = 0
    def destroy(self): self.destroyed += 1
class T(unittest.TestCase):
    def _registry(self):
        reg = mod.ObjectRegistry(); reg.add_library(mod.clock_library())
        return reg
    def test_creator_raise_destroys_leftover(self):
        obj = Obj(); out = mod.SharedSlot()
        def creator(record, name, raw_slot, message_slot):
            raw_slot[0] = obj
            raise RuntimeError("boom")
        with self.assertRaises(RuntimeError):
            mod.dispatch(self._registry(), "TimeEmulatedSystemClock",
                         out, {mod.FIXTURE_INVOKER: creator})
        self.assertEqual(obj.destroyed, 1)
        self.assertIsNone(out.object)
    def test_normal_dispatch_unchanged(self):
        out = mod.SharedSlot()
        status, out = mod.dispatch(
            self._registry(), "TimeEmulatedSystemClock", out,
            mod.DEFAULT_INVOKERS)
        self.assertEqual(status.code, mod.K_OK)
        self.assertIsNotNone(out.object)
if __name__ == "__main__":
    unittest.main()
