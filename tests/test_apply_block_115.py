"""Application of one block: stored bodies against node #115, with corruption controls."""
import contextlib
import importlib.util
import io
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-apply-block"
spec = importlib.util.spec_from_file_location("verify_apply_block", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class ApplyBlock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = verify.Node()

    def test_stored_bodies_replay(self):
        rec, bodies = verify.load()
        verify.replay(self.node, rec, bodies)
        self.assertEqual([m["address"] for m in rec["models"]], ['0x5a04e40', '0x5a06600'])

    def test_corrupted_inputs_are_rejected(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            verify.controls(self.node)
        self.assertIn("controls rejected:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
