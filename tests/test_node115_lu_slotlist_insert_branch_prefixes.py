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
import node115_lu_slotlist_insert as mod  # noqa: E402
mod.FDE_START, mod.FDE_END = 0x1000, 0x2000
def parse(byte_text, mnemonic, operands=""):
    line = " 1000:\t%s \t%s %s" % (byte_text, mnemonic, operands)
    return mod._parse_body([line.rstrip()], None)
class T(unittest.TestCase):
    def test_prefixed_branches_validated(self):
        self.assertEqual(parse("74 02", "je", "1004"), ([], [(0x1000, 0x1004)], []))
        self.assertEqual(parse("2e 74 02", "je", "1005"), ([], [(0x1000, 0x1005)], []))
        self.assertEqual(parse("48 74 02", "je", "1005"), ([], [(0x1000, 0x1005)], []))
        self.assertEqual(parse("2e 0f 84 02 00 00 00", "je", "1009"), ([], [(0x1000, 0x1009)], []))
        self.assertEqual(parse("66 0f 84 02 00", "je", "1007"), ([], [(0x1000, 0x1007)], []))
        self.assertEqual(parse("2e e8 02 00 00 00", "call", "1008"), ([0x1000], [], []))
        self.assertEqual(parse("66 e8 02 00", "call", "1006"), ([0x1000], [], []))
        self.assertEqual(parse("f3 c3", "repz", "ret"), ([], [], [0x1000]))
        self.assertEqual(parse("c3", "ret"), ([], [], [0x1000]))
    def test_wrong_targets_refused(self):
        for byte_text, mnemonic, operands in (
                ("2e 74 02", "je", "9999"), ("90", "je", "1004"),
                ("f0 74 02", "je", "1005"), ("2e e8 02 00 00 00", "call", "9999"),
                ("66 0f 84 02 00 00 00", "je", "1009")):
            with self.assertRaises(Exception, msg=byte_text):
                parse(byte_text, mnemonic, operands)
if __name__ == "__main__":
    unittest.main()
