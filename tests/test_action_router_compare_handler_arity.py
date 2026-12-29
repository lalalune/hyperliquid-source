import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_router_115 as ar

class CompareHandlerArityTest(unittest.TestCase):
    H = ("handler", 1, 2, 3, 4, 5, 6)
    def test_surplus_handler_field_refused(self):
        real = ((self.H + ("EXTRA_REAL",),), b"x", True)
        mod = ((self.H + ("EXTRA_MOD",),), b"x")
        self.assertFalse(ar.compare(real, mod))
        self.assertFalse(ar.compare(((self.H + ("EXTRA",),), b"x", True), ((self.H,), b"x")))
    def test_exact_handler_still_equal(self):
        self.assertTrue(ar.compare(((self.H,), b"x", True), ((self.H,), b"x")))

if __name__ == "__main__":
    unittest.main()
