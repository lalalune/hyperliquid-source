"""Tests for RE-002-i11389-four-drop-partials (node #115, issue #11389)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

from registry_history import packet_row

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET = REPO_ROOT / "research/work-items/RE-002-i11389-four-drop-partials"
TARGET_ELF = REPO_ROOT / "artifacts/node/115/hl-node"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "_i11389_four_drop_partials_verify",
        PACKET / "verify.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestI11389FourDropPartials115(unittest.TestCase):
    def test_manifest_digests(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-four-drop-partials/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'src/allocator.rs', 'src/codec.rs', 'src/evm.rs', 'src/h2conn.rs', 'src/signed7702.rs', 'verify.py'])
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_prior_candidates_preserved(self) -> None:
        reg = json.loads((REPO_ROOT / "research/byte-windows.json").read_text())
        by_id = {w["id"]: w for w in reg["windows"]}
        for wid in [
            "node115-i3929-hse2-2a93c50",
            "node115-i3929-hse2-2aac2a0",
            "node115-i3929-hse2-29efc10",
            "node115-i3929-hse-1718220",
        ]:
            self.assertIn(wid, by_id)
            self.assertIn("prior_candidate", by_id[wid])
            self.assertEqual(
                packet_row(self, by_id[wid], PACKET.name)["evidence"],
                "research/work-items/RE-002-i11389-four-drop-partials/records.json",
            )

    def test_verify_all_and_controls(self) -> None:
        if not TARGET_ELF.exists():
            self.skipTest("artifacts/node/115/hl-node not present")
        mod = _load_verifier()
        res = mod.verify_all()
        self.assertEqual(res["windows"], 4)
        self.assertEqual(res["total_bytes"], 614)
        self.assertEqual(res["raw_equal_bytes"], 496)
        self.assertEqual(res["non_relocation_bytes"], 490)
        self.assertEqual(res["relocations"], 31)
        self.assertEqual(res["bit_flip_controls"], 490)
        self.assertEqual(res["reloc_drop_controls"], 31)


if __name__ == "__main__":
    unittest.main()
