import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

class F2F3PrefixOrderTests(unittest.TestCase):
    def test_last_f2_f3_prefix_wins(self):
        mod = load("x86_115")
        def dec(hx):
            raw = bytes.fromhex(hx)
            return mod.decode(lambda va, n: raw.ljust(n, b"\x90"), 0x1000)
        # String repeat mode: f2 f3 a6 = repe cmpsb (target 1),
        # f3 f2 a6 = repne cmpsb (target 2).
        self.assertEqual(dec("f2f3a6").target, 1)
        self.assertEqual(dec("f3f2a6").target, 2)
        # SSE scalar: f2 f3 0f10 = movss, f3 f2 0f10 = movsd.
        self.assertEqual(dec("f2f30f10c0").op, "movss")
        self.assertEqual(dec("f3f20f10c0").op, "movsd")
        # CRC32's mandatory F2: f3 f2 0f38 f1 is crc32.
        self.assertEqual(dec("f3f20f38f1c0").op, "crc32")
if __name__ == "__main__":
    unittest.main()
