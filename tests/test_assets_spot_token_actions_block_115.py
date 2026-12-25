"""RE-004 #3908: the cancels of freezeUser in #115, and the packet about them."""
from __future__ import annotations

import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-token-actions-block"


class SpotTokenActionsBlock115(unittest.TestCase):
    def test_instructions_controls_and_manifest(self):
        spec = importlib.util.spec_from_file_location("spot_token_actions_block_115", PKT / "verify.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertFalse(module.main())


if __name__ == "__main__":
    unittest.main()
