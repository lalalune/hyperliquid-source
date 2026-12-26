import importlib.util, pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

class SegmentAddrSizePrefixTests(unittest.TestCase):
    def test_fs_gs_and_address_size_prefixes_refused(self):
        mod = load("decimal_scaled_u64")
        # 64/65 48 8b 04 25 00000000 = mov rax, fs:/gs:[0]: the segment
        # base is part of the address. 67 8b 00 = mov eax, [eax]: the
        # address is truncated to 32 bits. Neither may decode as the
        # plain 64-bit form.
        for hx in ("64488b042500000000", "65488b042500000000", "678b00"):
            with self.assertRaises(mod.ToolError, msg=hx):
                mod.decode(bytes.fromhex(hx), 0, 0x1000)
        # Controls: plain form and a null CS override still decode.
        self.assertEqual(mod.decode(bytes.fromhex("488b042500000000"), 0, 0x1000).size, 8)
        self.assertEqual(mod.decode(bytes.fromhex("2e488b042500000000"), 0, 0x1000).size, 9)
if __name__ == "__main__":
    unittest.main()
