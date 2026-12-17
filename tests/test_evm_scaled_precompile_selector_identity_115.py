"""RE-011: node #115 evm scaled-precompile selector byte identity (0x46a0eb0)."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-node115-evm-scaled-precompile-selector-identity"
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"


def _load():
    spec = importlib.util.spec_from_file_location("re011_evm_scaled_selector_identity", PACKET / "verify.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(BINARY.exists(), "node #115 binary required")
class EvmScaledPrecompileSelectorIdentity115(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load()
        cls.target = cls.mod.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_live_rebuild_matches_the_complete_fde(self) -> None:
        self.mod.verify(self.doc, self.blob, self.target, build=True)
        self.assertEqual(self.doc["component"], "evm")
        self.assertEqual(self.doc["summary"], {
            "windows": 1, "target_bytes": 241, "raw_equal_windows": 0,
            "relocation_qualified_windows": 1, "unmatched_windows": 0,
            "raw_equal_bytes": 213, "relocation_bytes": 28,
        })
        rec = self.doc["records"][0]
        self.assertEqual((rec["start"], rec["end"]), (0x46A0EB0, 0x46A0FA1))
        self.assertEqual(rec["non_relocation_difference_offsets"], [])
        self.assertEqual([r["offset"] for r in rec["relocations"]], [132 + 16 * i for i in range(7)])

    def test_table_records_are_authenticated(self) -> None:
        checks = self.doc["records"][0]["data_checks"]
        self.assertEqual(len(checks), 21)
        self.assertEqual(sum("rip_at" in c for c in checks), 7)

    def test_negative_controls_are_rejected(self) -> None:
        self.assertEqual(self.mod.negative_controls(self.doc, self.blob, self.target), 5)


if __name__ == "__main__":
    unittest.main()
