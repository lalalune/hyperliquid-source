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
import thread_local_dtor_registration_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_register_during_drain_panics(self):
        reg = mod.DtorRegistry(); seen = []
        def dtor(_t):
            seen.append(reg.guard)
            with self.assertRaises(mod.RegistrationPanic):
                reg.register_dtor("new", lambda _y: seen.append("new"))
        reg.register_dtor("a", dtor)
        calls = reg.run_dtors()
        self.assertEqual(seen, [-1])
        self.assertEqual([t for _d, t in calls], ["a"])
        self.assertEqual((reg.guard, reg.entries, reg.capacity), (0, [], 0))
    def test_recursive_runner_panics_and_guard_stays(self):
        reg = mod.DtorRegistry()
        reg.register_dtor("a", lambda _t: reg.run_dtors())
        with self.assertRaises(mod.RunnerPanic):
            reg.run_dtors()
        self.assertEqual(reg.guard, -1)
    def test_normal_lifo_drain_unchanged(self):
        reg = mod.DtorRegistry(); order = []
        reg.register_dtor("a", lambda t: order.append(t))
        reg.register_dtor("b", lambda t: order.append(t))
        reg.run_dtors()
        self.assertEqual(order, ["b", "a"])
        self.assertEqual(reg.guard, 0)
if __name__ == "__main__":
    unittest.main()
