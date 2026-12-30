"""Offline verification and negative controls for RE-007-node115-dex-registry-cooldown-366f170 (issue #3915)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-dex-registry-cooldown-366f170"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from replaced_rows import packet_rows  # noqa: E402
import byte_progress  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("dexreg_cooldown_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DexRegistryCooldown115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_rebuild()
        self.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.bodies = (PACKET / "bodies.bin").read_bytes()
        self.components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-cooldown-366f170/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/l1/Cargo.toml', 'probe/l1/src/lib.rs', 'probe/src/main.rs', 'probe/support/Cargo.toml', 'probe/support/src/lib.rs', 'rebuild.py', 'records.json'])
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
        self.assertEqual(sm["first_party_bytes"], 704)
        self.assertEqual(sm["dependency_windows"], 0)
        self.assertEqual(sm["total_bytes"], 704)
        self.assertEqual(sm["raw_equal_bytes"], 669)
        self.assertEqual(sm["relocation_bytes"], 36)
        rejected = self.mod.run_negative_controls(self.doc, self.bodies, bin_data, fdes)
        self.assertEqual(rejected, 6)

    def test_staged_byte_progress_load_coverage(self):
        reg = byte_progress.load_registry(ROOT)
        delta = self.mod.build_delta(self.doc)
        merged = {
            **reg,
            "evidence_sha256": {**reg["evidence_sha256"], **delta["evidence_sha256"]},
        }
        # Stage this packet's input. Check each newer placement before
        # restoring the row whose relocation count the test measures.
        ids = {w["id"] for w in delta["windows"]}
        live = [w for w in reg["windows"] if w["id"] in ids]
        original = packet_rows(ROOT, live, PACKET.name)
        existing_ids = {w["id"] for w in live}
        new_wins = [w for w in delta["windows"] if w["id"] not in existing_ids]
        merged["windows"] = [w for w in reg["windows"] if w["id"] not in ids] + original + new_wins
        scratch = ROOT / "work" / "dexreg-cooldown-366f170"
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
            self.assertEqual(row["bytes"], 704)
            self.assertEqual(row["relocation_bytes"], 36)

    def test_registered_windows_match_records(self):
        reg = byte_progress.load_registry(ROOT)
        ids = {rec["id"] for rec in self.doc["records"]}
        live = [w for w in reg["windows"] if w["id"] in ids]
        by_id = {w["id"]: w for w in packet_rows(ROOT, live, PACKET.name)}
        for rec in self.doc["records"]:
            win = by_id[rec["id"]]
            self.assertEqual((win["start"], win["end"]), (rec["start"], rec["end"]))
            self.assertEqual(win["target_body_sha256"], rec["target_body_sha256"])
            self.assertEqual(win["source"]["body_sha256"], rec["source_body_sha256"])

    def test_target_constants(self):
        bin_data = (ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes()
        secs = self.mod.parse_elf_sections(bin_data)
        def at(va, n):
            for s in secs:
                if s[3] and s[3] <= va < s[3] + s[5] and s[2] != 8:
                    off = s[4] + va - s[3]
                    return bin_data[off : off + n]
            raise AssertionError(hex(va))
        import struct
        self.assertEqual(struct.unpack("<d", at(0x459530, 8))[0], 2.5)
        self.assertEqual(struct.unpack("<3i", at(0x4679D0, 12)), (0x7FFFD6DE, 86399, 999_999_999))

if __name__ == "__main__":
    unittest.main()
