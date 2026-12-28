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
import slot_lookup_append_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_maker_spellings_refused(self):
        el = mod.make_element(key=5, flag=1, hi=10, lo=3)
        for make in (lambda: mod.make_slot(mode1=1, count1=1, table1=[(0, [5])]),
                     lambda: mod.make_slot(chain1=(el,)),
                     lambda: mod.make_slot(table1={0: (5,)}),
                     lambda: mod.make_group(items=(el,), cap=True),
                     lambda: mod.make_accumulator(groups=(mod.make_group(),))):
            with self.assertRaises(mod.SlotLookupError):
                make()
        slot = mod.make_slot(mode1=1, count1=1, table1={0: [5]})
        self.assertEqual(slot["table1"], {0: [5]})
    def test_evil_bucket_key_never_compared(self):
        acc = mod.make_accumulator(groups=[mod.make_group(cap=1)])
        class Evil:
            def __hash__(self): return hash(0)
            def __eq__(self, other):
                acc["fb0"] = 999
                return True
        slot = mod.make_slot(mode1=1, count1=1, table1={Evil(): [5]})
        mod.slot_lookup([slot], acc, mod.make_element(key=5, flag=0), 0)
        self.assertEqual(acc["fb0"], 0)
if __name__ == "__main__":
    unittest.main()
