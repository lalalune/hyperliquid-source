"""Offline verification and negative controls for RE-010-i3919-exchange-token-bootstrap (issue #3919)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3919-exchange-token-bootstrap"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("exchange_token_bootstrap_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ExchangeTokenBootstrap115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_rebuild()
        self.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.bodies = (PACKET / "bodies.bin").read_bytes()
        self.components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-token-bootstrap/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/main.rs', 'probe/support/Cargo.toml', 'probe/support/src/lib.rs', 'rebuild.py', 'records.json'])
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
        self.assertEqual(sm["window_count"], 2)
        self.assertEqual(sm["first_party_windows"], 2)
        self.assertEqual(sm["first_party_bytes"], 1798)
        self.assertEqual(sm["dependency_windows"], 0)
        self.assertEqual(sm["total_bytes"], 1798)
        self.assertEqual(sm["raw_equal_bytes"], 1678)
        self.assertEqual(sm["relocation_bytes"], 144)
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
        scratch = ROOT / "work" / "exchange-token-bootstrap"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as td:
            staged = Path(td) / "staged-byte-windows.json"
            staged.write_text(json.dumps(merged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, str(staged.relative_to(ROOT)), self.components)
        by_id = {w["id"]: w for w in cov["windows"]}
        for spec in self.mod.WINDOW_SPECS:
            row = by_id[spec["id"]]
            self.assertEqual(row["component"], "exchange")
            self.assertTrue(row["relocation_qualified"], spec["id"])
            self.assertNotIn("dependency", row)
            self.assertEqual(row["bytes"], 899)
            self.assertIn(row["relocation_bytes"], (0, 72))

    def test_registered_windows_match_records(self):
        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        for rec in self.doc["records"]:
            win = by_id[rec["id"]]
            self.assertEqual((win["start"], win["end"]), (rec["start"], rec["end"]))
            self.assertEqual(win["target_body_sha256"], rec["target_body_sha256"])
            prior = win.get("prior_candidate", win)
            self.assertEqual(prior["source"]["body_sha256"], rec["source_body_sha256"])

    def test_two_instances_differ_only_in_flag_offset(self):
        recs = self.doc["records"]
        self.assertEqual([r["instance"] for r in recs], ["St2", "St"])
        a = self.bodies[recs[0]["source_offset"] : recs[0]["source_offset"] + 899]
        b = self.bodies[recs[1]["source_offset"] : recs[1]["source_offset"] + 899]
        masked = {i for r in recs[0]["relocations"] for i in range(r["offset"], r["offset"] + r["width"])}
        masked |= {i for r in recs[1]["relocations"] for i in range(r["offset"], r["offset"] + r["width"])}
        diff = [i for i in range(899) if i not in masked and a[i] != b[i]]
        self.assertEqual(bytes(a[i] for i in diff), bytes.fromhex("0a17"))
        self.assertEqual(bytes(b[i] for i in diff), bytes.fromhex("9a0b"))


if __name__ == "__main__":
    unittest.main()
