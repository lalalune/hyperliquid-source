import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: [], uleb=lambda *a: (0, 0)))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

NAMES = ['re11_storage_account_extcodecopy115', 're11_storage_cache_load115', 're11_storage_warm115', 're11_transient_storage115', 're11_warm_table115', 're16_db_home_chain115']
class FsRipRelativeTests(unittest.TestCase):
    def test_fs_prefix_refuses_rip_relative_operand(self):
        for name in NAMES:
            mod = load(name)
            with self.subTest(name=name):
                # 64 48 8b 05 10000000 = mov rax, fs:[rip+0x10]; FS.base is
                # added to the RIP-relative address, so the plain
                # rip+len+disp address must not be evaluated.
                form = mod.decode(bytes.fromhex("64488b0510000000"), 0x1000)
                self.assertTrue(form["fs"])
                m = mod.Machine.__new__(mod.Machine); m.regs = [0] * 16
                if getattr(mod, "FS_BASE", None) is None:
                    with self.assertRaises(mod.ToolError):
                        m.ea(form["rm"], form, 0x1000)
                else:
                    self.assertEqual(m.ea(form["rm"], form, 0x1000), 0x1018 + mod.FS_BASE)
                # Controls: plain RIP-relative and FS register-base forms.
                plain = mod.decode(bytes.fromhex("488b0510000000"), 0x1000)
                self.assertEqual(m.ea(plain["rm"], plain, 0x1000), 0x1017)
                fsreg = mod.decode(bytes.fromhex("64488b00"), 0x1000)
                if getattr(mod, "FS_BASE", None) is None:
                    with self.assertRaises(mod.ToolError):
                        m.ea(fsreg["rm"], fsreg, 0x1000)
                else:
                    self.assertEqual(m.ea(fsreg["rm"], fsreg, 0x1000), mod.FS_BASE)
if __name__ == "__main__":
    unittest.main()
