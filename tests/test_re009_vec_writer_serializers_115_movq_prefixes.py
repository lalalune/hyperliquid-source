import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re009_vec_writer_serializers_115 as mod  # noqa: E402
def dec(code):
    return mod.decode2(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
class T(unittest.TestCase):
    def test_movq_store_prefix_sequences(self):
        for code, ln in (("660fd6c1", 4), ("66660fd6c1", 5),
                         ("3e660fd6c1", 5), ("662e0fd6c1", 5),
                         ("48660fd6c1", 5), ("64660fd6c1", 5),
                         ("66480fd6c1", 5), ("660fd603", 4)):
            f = dec(code)
            self.assertEqual(f["op"], 0xfd6, code)
            self.assertEqual(f["len"], ln, code)
    def test_imm16_prefix_sequences(self):
        for code, ln in (("66c7c03412", 5), ("4866c7c03412", 6),
                         ("6666c7c03412", 6), ("2e66c7c03412", 6)):
            f = dec(code)
            self.assertEqual((f["imm"], f["size"], f["len"]), (0x1234, 16, ln), code)
    def test_fault_forms_refused(self):
        for code in ("f0660fd6c1", "66f20fd6c1", "67660fd603",
                     "2e" * 12 + "660fd6c1"):
            with self.assertRaises(Exception, msg=code):
                dec(code)
if __name__ == "__main__":
    unittest.main()
