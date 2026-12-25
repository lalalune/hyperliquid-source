import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target  # noqa: E402

class Cbw6698Tests(unittest.TestCase):
    def decode(self, code):
        code = code + b"\x90" * 16
        return target.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)

    def test_66_98_is_cbw_not_cwde(self):
        # 66 98 is CBW: sign-extend AL into AX, upper bits preserved.
        # Decoding it as CWDE sign-extends AX into EAX instead, so
        # e.g. RAX=0x...0080 must become AX=0xFF80, not EAX=0x80.
        ins = self.decode(b"\x66\x98")
        self.assertEqual(ins.op, "cbw")
        self.assertEqual(ins.size, 2)

    def test_98_forms_preserved(self):
        self.assertEqual(self.decode(b"\x98").op, "cwde")
        self.assertEqual(self.decode(b"\x48\x98").op, "cdqe")
        # REX.W wins over the 66 prefix.
        self.assertEqual(self.decode(b"\x66\x48\x98").op, "cdqe")

if __name__ == "__main__":
    unittest.main()
