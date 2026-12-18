import importlib.util
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-bufwriter-drop"
spec = importlib.util.spec_from_file_location("abci_bufwriter_drop_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AbciBufwriterDrop115(unittest.TestCase):
    def test_extent_mismatch_and_static_bindings(self):
        result = verify.audit()
        self.assertEqual(result["target_bytes"], 348)
        self.assertEqual(result["candidate_bytes"], 340)
        self.assertEqual(result["comparison_mode"], "extent-mismatch")
        self.assertEqual(result["target_error_destructor"], "call")
        self.assertEqual(result["candidate_error_destructor"], "jmp")
        self.assertGreater(result["control_bytes"], 348)
        self.assertFalse(result["identity_credit"])
        self.assertEqual(result["canonical_window_id"], "node115-fp-abci-root-leaf-drop-41d4490")
        self.assertFalse(result["alternate_window_registered"])


if __name__ == "__main__":
    unittest.main()
