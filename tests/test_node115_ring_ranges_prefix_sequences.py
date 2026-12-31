import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "reproduce"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    _m.expected_unwind_count = lambda *a: 0
    _m.load_inventory = lambda *a: None
    sys.modules.setdefault(_n, _m)
import node115_ring_ranges as mod  # noqa: E402
def row(code):
    return mod.decode(bytes.fromhex(code), 0x1000)[0]
class T(unittest.TestCase):
    def test_prefix_sequences_decode(self):
        self.assertEqual(row("89c8")["operands"], ["eax", "ecx"])
        self.assertEqual(row("2e89c8")["size"], 3)
        self.assertEqual(row("6689c8")["operands"], ["ax", "cx"])
        self.assertEqual(row("486689c8")["operands"], ["ax", "cx"])
        self.assertEqual(row("664889c8")["operands"], ["rax", "rcx"])
        self.assertEqual(row("6789c8")["size"], 3)
        self.assertEqual(row("f389c8")["size"], 3)
        self.assertEqual(row("2e7402")["mnemonic"], "je")
        self.assertEqual(row("487402")["mnemonic"], "je")
        self.assertEqual(row("48c3")["mnemonic"], "ret")
        r = row("6669c13412")
        self.assertEqual((r["operands"], r["size"]), (["ax", "cx", "4660"], 5))
    def test_fault_forms_refused(self):
        for code in ("678903", "648903", "f089c8", "2e" * 14 + "89c8"):
            with self.assertRaises(Exception, msg=code):
                row(code)
if __name__ == "__main__":
    unittest.main()
