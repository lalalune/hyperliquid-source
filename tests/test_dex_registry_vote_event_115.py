"""Offline verification and negative controls for RE-007-node115-dex-registry-vote-event (issue #3920)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-dex-registry-vote-event"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("dexreg_vote_event_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DexRegistryVoteEvent115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_rebuild()
        self.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.bodies = (PACKET / "bodies.bin").read_bytes()
        self.components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-vote-event/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/clearinghouses.rs', 'probe/src/main.rs', 'probe/support/Cargo.toml', 'probe/support/src/lib.rs', 'rebuild.py', 'records.json', 'twin_scan.py', 'verify.py'])
        lines = [
            line.strip()
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), want, rel)

    def test_committed_artifacts_and_negative_controls(self):
        bin_data = (ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes()
        fdes = self.mod.load_fde_map()
        sm = self.mod.verify_records(self.doc, self.bodies, bin_data, fdes, live_units=None)
        self.assertEqual(sm["window_count"], 1)
        self.assertEqual(sm["first_party_windows"], 1)
        self.assertEqual(sm["first_party_bytes"], 691)
        self.assertEqual(sm["dependency_windows"], 0)
        self.assertEqual(sm["total_bytes"], 691)
        self.assertEqual(sm["raw_equal_bytes"], 616)
        self.assertEqual(sm["relocation_bytes"], 76)
        rejected = self.mod.run_negative_controls(self.doc, self.bodies, bin_data, fdes)
        self.assertEqual(rejected, 6)

    def test_staged_byte_progress_load_coverage(self):
        reg = byte_progress.load_registry(ROOT)
        delta = self.mod.build_delta(self.doc)
        merged = {
            **reg,
            "evidence_sha256": {**reg["evidence_sha256"], **delta["evidence_sha256"]},
        }
        existing_ids = {w["id"] for w in reg["windows"]}
        new_wins = [w for w in delta["windows"] if w["id"] not in existing_ids]
        merged["windows"] = reg["windows"] + new_wins
        scratch = ROOT / "work" / "dexreg-vote-event"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as td:
            staged = Path(td) / "staged-byte-windows.json"
            staged.write_text(json.dumps(merged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, str(staged.relative_to(ROOT)), self.components)
        by_id = {w["id"]: w for w in cov["windows"]}
        for spec in self.mod.WINDOW_SPECS:
            row = by_id[spec["id"]]
            self.assertEqual(row["component"], "dex-registry")
            self.assertTrue(row["relocation_qualified"], spec["id"])
            self.assertNotIn("dependency", row)
            self.assertEqual(row["bytes"], 691)
            self.assertLessEqual(row["relocation_bytes"], 76)

    def test_registered_windows_match_records(self):
        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        for rec in self.doc["records"]:
            win = by_id[rec["id"]]
            self.assertEqual((win["start"], win["end"]), (rec["start"], rec["end"]))
            self.assertEqual(win["target_body_sha256"], rec["target_body_sha256"])
            cur = win
            while cur["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur["source"]["body_sha256"], rec["source_body_sha256"])

    def test_fde_set(self):
        recs = self.doc["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], [(0x2C02DD0, 0x2C03083)])
        self.assertEqual([r["instance"] for r in recs], ["St"])

    def test_timed_copy_and_drop_are_counted_once_by_action_dispatch(self):
        # RE-010 recovered the distinct drop edge that kept this copy out of RE-007.
        windows = byte_progress.load_registry(ROOT)["windows"]
        node = self.mod.BINARY_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(), self.mod.EXPECTED_BINARY_SHA256)
        text_va, text_off = self.mod.read_target_text_info(node)
        fdes = self.mod.load_fde_map()
        for start, end in [(0x54F2B10, 0x54F2DC3), (0x5631820, 0x563198B)]:
            hits = [w for w in windows if w["target"] == "node115"
                    and w["start"] < end and w["end"] > start]
            self.assertEqual(len(hits), 1)
            row = hits[0]
            self.assertEqual((row["start"], row["end"]), (start, end))
            self.assertEqual(row["component"], "action-dispatch")
            self.assertEqual(fdes[start], end)
            offset = text_off + start - text_va
            body = node[offset:offset + end - start]
            self.assertEqual(hashlib.sha256(body).hexdigest(), row["target_body_sha256"])

        site = 0x54F2DB6
        offset = text_off + site - text_va
        self.assertEqual(node[offset], 0xE8)
        displacement = int.from_bytes(node[offset + 1:offset + 5], "little", signed=True)
        self.assertEqual(site + 5 + displacement, 0x5631820)
    def test_only_lower_vote_instance_belongs_to_this_packet(self):
        # The other instance is independently registered by action-dispatch.
        # Only the lower caller may use this packet's evidence or body.
        reg = byte_progress.load_registry(ROOT)
        base = PACKET.relative_to(ROOT).as_posix()
        owned = []
        for w in reg["windows"]:
            cur = w
            while cur:
                if cur.get("evidence") == f"{base}/records.json" or cur.get("source", {}).get("path") == f"{base}/bodies.bin":
                    owned.append(w)
                    break
                cur = cur.get("prior_candidate")
        self.assertEqual([(w["start"], w["end"]) for w in owned], [(0x2C02DD0, 0x2C03083)])
        self.assertFalse(any(w["component"] == "dex-registry" and
                             w["start"] < 0x54F2DC3 and w["end"] > 0x54F2B10
                             for w in reg["windows"]))


if __name__ == "__main__":
    unittest.main()
