"""Value of an account in one class of holdings: stored bodies against node #115, with corruption controls."""
import contextlib
import importlib.util
import io
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-class-value"
spec = importlib.util.spec_from_file_location("verify_class_value", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class ClassValue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = verify.Node()

    def test_stored_bodies_replay(self):
        rec, bodies = verify.load()
        verify.replay(self.node, rec, bodies)
        self.assertEqual([m["address"] for m in rec["models"]], ['0x5575680', '0x5575f60'])

    def test_corrupted_inputs_are_rejected(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            verify.controls(self.node)
        self.assertIn("controls rejected:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
