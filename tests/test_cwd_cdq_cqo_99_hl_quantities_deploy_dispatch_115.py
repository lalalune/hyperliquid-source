import pathlib, sys, unittest
 ROOT = pathlib.Path(__file__).resolve().parents[1]
 sys.path.insert(0, str(ROOT / "tools"))
 import hl_quantities_deploy_dispatch_115 as target  # noqa: E402

 class Cwdcdqcqo99Tests(unittest.TestCase):
     def decode(self, code):
         code = code + b"\x90" * 16
         return target.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)

     def test_66_99_is_cwd(self):
         ins = self.decode(b"\x66\x99")
         self.assertEqual(ins.op, "cwd")
         self.assertEqual(ins.size, 2)

     def test_99_forms(self):
         self.assertEqual(self.decode(b"\x99").op, "cdq")
         self.assertEqual(self.decode(b"\x48\x99").op, "cqo")
         self.assertEqual(self.decode(b"\x66\x48\x99").op, "cqo")

 if __name__ == "__main__":
     unittest.main()
 