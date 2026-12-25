import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import vault_move_115 as target  # noqa: E402

class Cbw6698Tests(unittest.TestCase):
    def form(self, code):
        return target.decode(code + b"\x90" * 16, 0x1000)

    def test_66_98_decodes_as_16_bit_98(self):
        # 66 98 is CBW (sign-extend AL into AX); the executor must take
        # the size-16 arm instead of failing as an unsupported cwde form.
        form = self.form(b"\x66\x98")
        self.assertEqual(form["op"], 0x98)
        self.assertEqual(form["size"], 16)
        self.assertEqual(form["len"], 2)

    def test_98_sizes_preserved(self):
        self.assertEqual(self.form(b"\x98")["size"], 32)
        self.assertEqual(self.form(b"\x48\x98")["size"], 64)
        # REX.W wins over the 66 prefix.
        self.assertEqual(self.form(b"\x66\x48\x98")["size"], 64)

if __name__ == "__main__":
    unittest.main()
