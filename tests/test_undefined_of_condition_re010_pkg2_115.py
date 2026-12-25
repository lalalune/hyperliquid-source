import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: [], uleb=lambda *a: (0,0)))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

NAMES = ['re010_action_msgpack_identifier_115', 're010_action_msgpack_number_identifier_115', 're010_action_msgpack_struct_any_115', 're010_action_type_matcher_115', 're010_action_variant_bytes_115', 're010_content_map_seq_visitors_115']
class UndefinedOfConditionTests(unittest.TestCase):
    def test_signed_conditions_refuse_undefined_of(self):
        for name in NAMES:
            mod = load(name)
            with self.subTest(name=name):
                m = mod.Machine.__new__(mod.Machine)
                # ROL/SHL with count != 1 leaves OF undefined (modelled None).
                m.flags = dict(z=0, c=0, s=0, o=None, p=1)
                for cc in (0, 1, 12, 13, 14, 15):  # jo/jno/jl/jge/jle/jg
                    with self.assertRaises(mod.Fault):
                        m.cond(cc)
                self.assertFalse(m.cond(2))  # jb reads CF only (control)
                self.assertTrue(m.cond(5))   # jne reads ZF only (control)
                m.flags = dict(z=0, c=0, s=0, o=0, p=1)
                self.assertFalse(m.cond(12)); self.assertTrue(m.cond(13)); self.assertTrue(m.cond(15))
if __name__ == "__main__":
    unittest.main()
