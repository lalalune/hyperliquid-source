import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import pdi_name_lookup115 as mod
def dec(code):
    body = bytes(code)
    return mod.decode_body(body, start=0x400000, end=0x400000 + len(body))
class T(unittest.TestCase):
    def test_opsize16_near_branch_refused(self):
        with self.assertRaises(mod.DecodeError):
            dec([0x66, 0x0f, 0x84, 1, 0, 0, 0])
    def test_rel32_controls(self):
        ins = dec([0x0f, 0x84, 1, 0, 0, 0])[0]
        self.assertEqual((ins.op, ins.size, ins.a), ("je", 6, ("i", 0x400007)))
        # 66h + REX.W is the 64-bit rel32 form again.
        ins = dec([0x66, 0x48, 0x0f, 0x84, 1, 0, 0, 0])[0]
        self.assertEqual((ins.op, ins.size, ins.a), ("je", 8, ("i", 0x400009)))

if __name__ == "__main__": unittest.main()
