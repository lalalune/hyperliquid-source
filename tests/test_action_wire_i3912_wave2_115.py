"""Verification & regression tests for RE-010-i3912-action-wire-wave2 (#3912)."""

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
PACKET_DIR = ROOT / "research" / "work-items" / "RE-010-i3912-action-wire-wave2"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
VERIFY_PY = PACKET_DIR / "verify.py"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODIES_SHA256 = "5e120b4a9170658e34efb222687be8e34c4bc5106a2431d4af99c3baa9faaf03"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestActionWireI3912Wave2(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        cls.bodies = BODIES_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        lines = [l.strip() for l in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 13)
        for line in lines:
            digest, rel = line.split("  ", 1)
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")

        for rel in ("README.md", "records.json", "offline.log", "Cargo.toml", "wire/src/lib.rs", "sig/src/lib.rs", "driver/src/main.rs"):
            raw = (PACKET_DIR / rel).read_text(encoding="utf-8")
            for tok in ("/home/", "/srv/", "/tmp/", "gh" + "p_", "github" + "_pat_", "PRIVATE " + "KEY-----"):
                self.assertNotIn(tok, raw, f"Unexpected leak {tok!r} in {rel}")
        for rs in ("wire/src/lib.rs", "sig/src/lib.rs", "driver/src/main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PACKET_DIR / rs).read_text(encoding="utf-8"))

    def test_records_schema_bodies_and_zero_overlap(self) -> None:
        d = self.doc
        self.assertEqual(d["packet_id"], "RE-010-i3912-action-wire-wave2")
        self.assertEqual(d["issue"], "#3912")
        self.assertEqual(d["component"], "action-wire")
        self.assertEqual(d["target_sha256"], TARGET_SHA256)
        self.assertEqual(d["summary"]["bodies_bin_sha256"], BODIES_SHA256)
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), BODIES_SHA256)
        self.assertEqual(len(d["records"]), 1)

        rec = d["records"][0]
        self.assertEqual(rec["id"], "node115-i3912-action-wire-recover-signed-action-signer-36ac200")
        self.assertIsInstance(rec["start"], int)
        self.assertIsInstance(rec["end"], int)
        self.assertEqual(rec["start"], 0x36AC200)
        self.assertEqual(rec["end"], 0x36AC41C)
        self.assertEqual(rec["end"] - rec["start"], 540)
        self.assertEqual(rec["source_offset"], 0)
        self.assertEqual(rec["source_length"], 540)
        self.assertEqual(rec["non_relocation_diffs"], 0)
        self.assertEqual(rec["raw_equal_bytes"], 521)
        self.assertEqual(rec["relocation_count"], 5)
        self.assertEqual(hashlib.sha256(self.bodies[:540]).hexdigest(), rec["source_body_sha256"])

        for rl in rec["relocations"]:
            self.assertIsInstance(rl["offset"], int)
            self.assertIsInstance(rl["kind"], int)
            self.assertEqual(rl["width"], 4)
            self.assertIsInstance(rl["addend"], int)

        bw_index = ROOT / "research" / "byte-windows.json"
        if bw_index.is_file():
            idx_doc = json.loads(bw_index.read_text(encoding="utf-8"))
            all_wins = list(idx_doc.get("windows", []))
            for sh in idx_doc.get("shards", []):
                sp = ROOT / sh
                if sp.is_file():
                    all_wins.extend(json.loads(sp.read_text(encoding="utf-8")).get("windows", []))
            for w in all_wins:
                if w.get("id") == rec["id"]:
                    continue
                ws = int(w["start"], 0) if isinstance(w["start"], str) else int(w["start"])
                we = int(w["end"], 0) if isinstance(w["end"], str) else int(w["end"])
                self.assertFalse(ws < rec["end"] and rec["start"] < we, f"Overlap with {w.get('id')}")

        self.assertEqual(len(d["negative_controls"]["source"]), 3)
        self.assertTrue(all(x["status"] == "rejected" for x in d["negative_controls"]["source"]))
        self.assertEqual(len(d["negative_controls"]["binary"]), 4)
        self.assertTrue(all(x["status"] == "rejected" for x in d["negative_controls"]["binary"]))

    def test_rust_unit_tests_offline(self) -> None:
        if not (ROOT / "src" / "node115-l1-block-number-precompile" / "vendor" / "tiny-keccak-2.0.2").is_dir():
            self.skipTest("Vendored crates not present on sparse checkout")
        r_ver = subprocess.run(["cargo", "+1.95.0", "--version"], capture_output=True, text=True)
        cmd = ["cargo", "+1.95.0"] if (r_ver.returncode == 0 and "1.95.0" in r_ver.stdout) else ["cargo"]
        with tempfile.TemporaryDirectory(prefix="s4_aw_w2_test_") as td:
            env = os.environ.copy()
            env["CARGO_HOME"] = str(Path(td) / "cargo_home")
            Path(env["CARGO_HOME"]).mkdir()
            env["CARGO_TARGET_DIR"] = str(Path(td) / "target")
            res = subprocess.run(
                cmd + ["test", "--offline", "--locked", "-p", "wire", "--lib"],
                cwd=str(PACKET_DIR),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, msg=f"cargo test failed:\n{res.stdout}\n{res.stderr}")
            self.assertIn("4 passed; 0 failed", res.stdout)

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
            [sys.executable, "-O", "-B", str(VERIFY_PY), "--binary", target, "--check", "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"verify.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("PASS RE-010-i3912-action-wire-wave2", res.stdout)


if __name__ == "__main__":
    unittest.main()
