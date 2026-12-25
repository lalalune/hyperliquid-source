"""Regression & post-promotion-safe verification for RE-010-i3912-action-wire-relocations-wave2 (#3912)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-010-i3912-action-wire-relocations-wave2"
COMP_PATH = PACKET_DIR / "comparison.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
REBUILD_PY = PACKET_DIR / "rebuild.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PLACED_SHA256 = "804e6e6819745e0a6dc0ad3b17276799e4004d59410e93e55f810982ec3da942"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestActionWireI3912RelocationsWave2(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        cls.placed = PLACED_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        lines = [l.strip() for l in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 5)
        listed = set()
        for line in lines:
            digest, rel = line.split("  ", 1)
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing file in manifest: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        for req in ("rebuild.py", "specs.json", "comparison.json", "placed.bin", "evidence.md"):
            self.assertIn(req, listed)

        for fname in ("comparison.json", "specs.json", "evidence.md"):
            raw = (PACKET_DIR / fname).read_text(encoding="utf-8")
            for tok in ("/home/", "/srv/", "/tmp/", "gh" + "p_", "github" + "_pat_", "PRIVATE " + "KEY-----"):
                self.assertNotIn(tok, raw, f"Unexpected leak {tok!r} in {fname}")

    def test_schema_zero_peeking_and_negative_controls(self) -> None:
        c = self.comp
        self.assertEqual(c["packet_id"], "RE-010-i3912-action-wire-relocations-wave2")
        self.assertEqual(c["issue"], "#3912")
        self.assertEqual(c["component"], "action-wire")
        self.assertEqual(c["target_sha256"], TARGET_SHA256)
        self.assertEqual(c["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(c["zero_peeking"]["witness_target_overlap"], 0)
        self.assertEqual(c["zero_peeking"]["placed_by_rule"], {'non_s4_sym': 1724, 'tmpl_got_glob_dat': 1417, 'tmpl_got_rel_2w': 4366, 'tmpl_plt': 893})

        s = c["summary"]
        self.assertEqual(s["window_count"], 1514)
        self.assertEqual(s["total_bytes"], 1555438)
        self.assertEqual(s["placed_reloc_count"], 8400)
        self.assertEqual(s["raw_equal_gain_bytes"], 33227)
        self.assertEqual(s["newly_raw_equal_windows"], 130)
        self.assertEqual(s["newly_raw_equal_bytes"], 39405)
        self.assertEqual(s["non_reloc_diff_bytes"], 0)
        self.assertEqual(s["placed_bin_sha256"], PLACED_SHA256)
        self.assertEqual(hashlib.sha256(self.placed).hexdigest(), PLACED_SHA256)

        witness_vas = {int(v, 16) for v in c["witness_vas"]}
        self.assertEqual(len(witness_vas), 1124)

        recs = c["records"]
        self.assertEqual(len(recs), 1514)
        seen: set[int] = set()
        for rec in recs:
            start = rec["start"]
            end = rec["end"]
            length = rec["length"]
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertEqual(end - start, length)
            self.assertNotIn(start, seen)
            self.assertNotIn(start, witness_vas)
            seen.add(start)
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)
            self.assertGreater(rec["raw_equal_gain_bytes"], 0)
            off = rec["source_offset"]
            sl = self.placed[off : off + length]
            self.assertEqual(len(sl), length)
            self.assertEqual(hashlib.sha256(sl).hexdigest(), rec["source_body_sha256"])
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["offset"], int)
                self.assertEqual(rel["width"], 4)

        nc = c["negative_controls"]
        self.assertEqual(nc["truncation"]["status"], "detected")
        self.assertEqual(nc["va_plus_1_shift"]["detected"], nc["va_plus_1_shift"]["checked"])
        self.assertEqual(nc["tva_plus_4_perturb"]["detected"], nc["tva_plus_4_perturb"]["checked"])
        self.assertEqual(nc["non_reloc_bitflip"]["detected"], nc["non_reloc_bitflip"]["checked"])
        self.assertEqual(nc["reversibility"]["verified"], 1514)

    def test_post_promotion_safe_staged_byte_progress_coverage(self) -> None:
        reg_path = ROOT / "research" / "byte-windows.json"
        if not (ROOT / "research" / "components.json").is_file() or not reg_path.is_file():
            self.skipTest("Full repository metadata not present")
        try:
            reg = byte_progress.load_registry(ROOT)
        except ValueError:
            self.skipTest("Full work-items tree not present on sparse checkout")
        existing_spans = {
            (
                int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
                int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
            )
            for w in reg.get("windows", [])
        }
        pkt_rel = "research/work-items/RE-010-i3912-action-wire-relocations-wave2/comparison.json"
        bin_rel = "research/work-items/RE-010-i3912-action-wire-relocations-wave2/placed.bin"

        staged_windows = []
        for idx, rec in enumerate(self.comp["records"]):
            self.assertIn((rec["start"], rec["end"]), existing_spans)
            entry = {
                "id": rec["id"],
                "label": rec["label"],
                "component": "action-wire",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": bin_rel,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["length"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "action-wire zero-peeking relocation placement",
                "boundary_basis": "Exact node #115 .text FDE upgraded via pure ELF + held-out disjoint witness resolution",
                "evidence": pkt_rel,
            }
            if rec["relocations"]:
                entry["relocations"] = {
                    "path": pkt_rel,
                    "pointer": ["records", idx, "relocations"],
                }
            staged_windows.append(entry)

        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        staged = {
            "schema_version": reg.get("schema_version", 1),
            "targets": reg["targets"],
            "windows": staged_windows,
            "evidence_sha256": {
                pkt_rel: sha256_file(COMP_PATH),
                bin_rel: sha256_file(PLACED_PATH),
            },
        }
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="stage_s4_reloc_") as td:
            staged_path = Path(td) / "byte-windows-staged.json"
            staged_path.write_text(json.dumps(staged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, staged_path, comps)
            c_entry = cov["components"]["action-wire"]
            self.assertEqual(c_entry["windows"], 1514)
            self.assertEqual(c_entry["bytes"], self.comp["summary"]["total_bytes"])
            self.assertEqual(c_entry["raw_equal_bytes"], self.comp["summary"]["raw_equal_bytes"])
            self.assertEqual(c_entry["raw_equal_windows"], 130)

    def test_live_double_build_against_target_binary_if_present(self) -> None:
        cands = [
            os.environ.get("HL_NODE_115_BIN", ""),
            os.environ.get("HL_NODE_115", ""),
            "/srv/lfs-cache/hl-node-115",
            str(ROOT / "artifacts" / "node" / "115" / "hl-node"),
            str(ROOT / "artifacts" / "hl-node-115"),
            str(ROOT / "work" / "hl-node-115"),
        ]
        target = next((p for p in cands if p and Path(p).is_file() and Path(p).stat().st_size > 1_000_000), None)
        if target is None:
            self.skipTest("hl-node-115 binary not present locally")
        res = subprocess.run(
            [sys.executable, "-O", "-B", str(REBUILD_PY), "--binary", target, "--check", "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"rebuild.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("PASS RE-010-i3912-action-wire-relocations-wave2", res.stdout)


if __name__ == "__main__":
    unittest.main()
