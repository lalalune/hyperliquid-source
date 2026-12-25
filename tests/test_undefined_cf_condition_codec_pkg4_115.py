import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: [], uleb=lambda *a: (0,0)))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

NAMES = ['evm_tx_rmp_structs_115', 're015_btreeset_u32_115', 're015_rmp_seq_newtype_115', 're015_rmp_vecdeque_u64_115', 're015_rmp_write_uint_b_115']
class UndefinedCfConditionTests(unittest.TestCase):
    def test_unsigned_conditions_refuse_undefined_cf(self):
        for name in NAMES:
            mod = load(name)
            with self.subTest(name=name):
                m = mod.Machine.__new__(mod.Machine)
                # DIV/IDIV/BSR leave CF undefined (modelled None here).
                m.cf = None; m.of = False; m.zf = False; m.sf = False; m.pf = True
                for code in (2, 3, 6, 7):  # jb/jae/jbe/ja
                    with self.assertRaises(mod.ToolError):
                        m.cond(code, 0)
                self.assertTrue(m.cond(5, 0))   # jne reads ZF only (control)
                self.assertTrue(m.cond(1, 0))   # jno reads OF only (control)
                m.cf = True
                self.assertTrue(m.cond(2, 0)); self.assertFalse(m.cond(3, 0)); self.assertFalse(m.cond(7, 0))
if __name__ == "__main__":
    unittest.main()
