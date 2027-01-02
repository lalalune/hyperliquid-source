from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-agent-send-asset"
SHARD = ROOT / "research/byte-windows/fp-action-dispatch-agent-send-asset.json"


def _load_verify():
    spec = importlib.util.spec_from_file_location(
        "_action_dispatch_agent_send_asset_115_verify",
        PACKET / "verify.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestActionDispatchAgentSendAsset115(unittest.TestCase):
    def test_verify_offline_and_controls(self) -> None:
        mod = _load_verify()
        summary = mod.verify_records(rebuild=False, record=False)
        self.assertEqual(summary["windows"], 3)
        self.assertEqual(summary["bytes"], 3306)
        self.assertEqual(summary["non_rel"], 3162)
        self.assertEqual(summary["relocs"], 36)
        self.assertEqual(summary["bit_controls"], 3162)
        self.assertEqual(summary["reloc_drop_controls"], 36)
        self.assertEqual(summary["swap_controls"], 3)

    def test_registry_shard_matches_records(self) -> None:
        shard = json.loads(SHARD.read_text(encoding='utf-8'))["windows"]
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(shard), 3)
        self.assertEqual(
            [w["id"] for w in shard],
            [w["id"] for w in records["windows"]],
        )
        for sw, rw in zip(shard, records["windows"]):
            self.assertEqual(sw["component"], "action-dispatch")
            self.assertEqual(sw["target"], "node115")
            self.assertEqual(sw["start"], rw["start"])
            self.assertEqual(sw["end"], rw["end"])
            self.assertEqual(sw["target_body_sha256"], rw["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
