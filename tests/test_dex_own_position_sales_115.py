"""Perp sale orders of a DEX account after a backstop: stored bodies against node #115, with corruption controls."""
import contextlib
import importlib.util
import io
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-dex-own-position-sales"
spec = importlib.util.spec_from_file_location("verify_dex_own_position_sales", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class DexOwnPositionSales(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = verify.Node()

    def test_stored_bodies_replay(self):
        rec, bodies = verify.load()
        verify.replay(self.node, rec, bodies)
        self.assertEqual([m["address"] for m in rec["models"]], ['0x276e270', '0x5938fc0', '0x593a150'])

    def test_corrupted_inputs_are_rejected(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            verify.controls(self.node)
        self.assertIn("controls rejected:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
