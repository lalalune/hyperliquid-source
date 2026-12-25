import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: [], uleb=lambda *a: (0,0)))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

NAMES = ['re010_content_value_reader_115', 're010_enum_variant_matchers_115', 're010_env79_variant_matchers_115', 're010_tag_or_content_key_115', 're010_tagged_content_visitor_115', 're010_variant_payload_dispatch_115']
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
