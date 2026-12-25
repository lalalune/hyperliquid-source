#!/usr/bin/env python3
"""Regression & post-promotion-safe verification for RE-001-i3906-foundation-vecdeque-search-pair (#3906)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-001-i3906-foundation-vecdeque-search-pair"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
VERIFY_PY = PACKET_DIR / "verify.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY_SHA256 = "cdf72cf2767a1fbb8e8983e2e0dcd4cad86eb25d20e8dc6c58a0099da46c8f81"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestFoundationI3906VecDequeSearchPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        cls.body = BODIES_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        lines = [l.strip() for l in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 7)
        listed = set()
        for line in lines:
            digest, rel = line.split("  ", 1)
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing file in manifest: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        for req in ("Cargo.toml", "Cargo.lock", "src/main.rs", "verify.py", "bodies.bin", "records.json", "evidence.md"):
            self.assertIn(req, listed)

        raw = RECORDS_PATH.read_text(encoding="utf-8")
        for tok in ("/home/", "/srv/", "/tmp/", "python3", "hostname", "gh" + "p_", "github" + "_pat_", "PRIVATE " + "KEY-----"):
            self.assertNotIn(tok, raw, f"Unexpected leak {tok!r} in records.json")

        src = (PACKET_DIR / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)

    def test_schema_and_negative_controls(self) -> None:
        d = self.doc
        self.assertEqual(d["packet_id"], "RE-001-i3906-foundation-vecdeque-search-pair")
        self.assertEqual(d["issue"], "#3906")
        self.assertEqual(d["component"], "foundation")
        self.assertEqual(d["target_sha256"], TARGET_SHA256)

        s = d["summary"]
        self.assertEqual(s["window_count"], 2)
        self.assertEqual(s["unique_compiled_body_bytes"], 684)
        self.assertEqual(s["total_bytes"], 1368)
        self.assertEqual(s["raw_equal_bytes"], 1368)
        self.assertEqual(s["raw_equal_windows"], 2)
        self.assertEqual(s["non_reloc_diff_bytes"], 0)
        self.assertEqual(s["relocation_count"], 0)
        self.assertEqual(s["bodies_bin_sha256"], BODY_SHA256)
        self.assertEqual(len(self.body), 684)
        self.assertEqual(hashlib.sha256(self.body).hexdigest(), BODY_SHA256)

        recs = d["records"]
        self.assertEqual(len(recs), 2)
        self.assertEqual([(r["start"], r["end"]) for r in recs], [(0x24C8C30, 0x24C8EDC), (0x57F57E0, 0x57F5A8C)])
        for r in recs:
            self.assertEqual(r["length"], 684)
            self.assertEqual(r["raw_equal_bytes"], 684)
            self.assertEqual(r["non_reloc_diff_bytes"], 0)
            self.assertEqual(r["relocations"], [])
            self.assertEqual(r["source_body_sha256"], BODY_SHA256)
            self.assertEqual(r["target_body_sha256"], BODY_SHA256)
            self.assertTrue(r["is_raw_equal"])

        nc = d["negative_controls"]
        self.assertEqual(nc["source_ctl_wrong_order"]["status"], "detected")
        self.assertGreater(nc["source_ctl_wrong_order"]["byte_diffs"], 0)
        self.assertEqual(nc["single_byte_bitflip"]["status"], "detected")
        self.assertEqual(nc["truncation"]["status"], "detected")
        self.assertEqual(nc["va_plus_1_shift"]["status"], "detected")
        self.assertEqual(nc["wrong_target_va"]["status"], "detected")

    def test_staged_byte_progress_coverage(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        pkt_rel = "research/work-items/RE-001-i3906-foundation-vecdeque-search-pair/records.json"
        bin_rel = "research/work-items/RE-001-i3906-foundation-vecdeque-search-pair/bodies.bin"
        staged_windows = []
        for rec in self.doc["records"]:
            staged_windows.append(
                {
                    "id": rec["id"],
                    "label": rec["label"],
                    "component": "foundation",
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
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": "Exact node #115 .text FDE rebuilt cleanly with rustc 1.95.0 (0 external crates)",
                    "evidence": pkt_rel,
                }
            )
        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        staged = {
            "schema_version": reg.get("schema_version", 1),
            "targets": reg["targets"],
            "windows": staged_windows,
            "evidence_sha256": {
                pkt_rel: sha256_file(RECORDS_PATH),
                bin_rel: sha256_file(BODIES_PATH),
            },
        }
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="stage_fnd_vd_pair_") as td:
            staged_path = Path(td) / "byte-windows-staged.json"
            staged_path.write_text(json.dumps(staged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, staged_path, comps)
            f_entry = cov["components"]["foundation"]
            self.assertEqual(f_entry["windows"], 2)
            self.assertEqual(f_entry["bytes"], 1368)
            self.assertEqual(f_entry["raw_equal_bytes"], 1368)
            self.assertEqual(f_entry["raw_equal_windows"], 2)

    def test_verify_against_target_binary_if_present(self) -> None:
        cands = [
            os.environ.get("HL_NODE_115_BIN", ""),
            str(ROOT / "artifacts" / "node" / "115" / "hl-node"),
            str(ROOT / "artifacts" / "hl-node-115"),
            str(ROOT / "work" / "hl-node-115"),
            "/srv/lfs-cache/hl-node-115",
        ]
        target = next((p for p in cands if p and Path(p).is_file() and Path(p).stat().st_size > 1_000_000), None)
        if target is None:
            self.skipTest("hl-node-115 binary not present locally")
        cmd = [sys.executable, "-O", "-B", str(VERIFY_PY), "--binary", target]
        # Full deterministic double-build + Rust unit tests when rustc 1.95.0 is installed
        has_rust195 = False
        if shutil.which("rustup"):
            r = subprocess.run(["rustup", "which", "--toolchain", "1.95.0", "cargo"], capture_output=True, text=True)
            has_rust195 = r.returncode == 0 and bool(r.stdout.strip())
        if has_rust195:
            cmd.extend(["--rebuild", "--double-build", "--rust-tests"])
        res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=f"verify.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("PASS RE-001-i3906-foundation-vecdeque-search-pair", res.stdout)


if __name__ == "__main__":
    unittest.main()
