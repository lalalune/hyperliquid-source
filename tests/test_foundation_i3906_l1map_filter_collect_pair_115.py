#!/usr/bin/env python3
"""Post-promotion-safe regression tests for RE-001-i3906-foundation-l1map-filter-collect-pair (#3906)."""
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
PKT = ROOT / "research" / "work-items" / "RE-001-i3906-foundation-l1map-filter-collect-pair"
RECORDS_PATH = PKT / "records.json"
BODIES_PATH = PKT / "bodies.bin"
MANIFEST_PATH = PKT / "MANIFEST.sha256"
README_PATH = PKT / "README.md"
VERIFY_PY = PKT / "verify.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_target_binary() -> str | None:
    for c in (
        os.environ.get("HL_NODE_115_BIN", ""),
        str(ROOT / "artifacts" / "node" / "115" / "hl-node"),
        str(ROOT / "artifacts" / "hl-node-115"),
        str(ROOT / "work" / "hl-node-115"),
    ):
        if c and Path(c).is_file() and Path(c).stat().st_size > 1_000_000:
            return c
    return None


class TestFoundationI3906L1MapFilterCollectPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        cls.bodies = BODIES_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-l1map-filter-collect-pair/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'records.json', 'verify.py'])
        entries = verify_packets.parse_manifest(MANIFEST_PATH)
        self.assertGreaterEqual(len(entries), 12)
        listed = set()
        for digest, rel in entries:
            fp = PKT / rel
            self.assertTrue(fp.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        for req in (
            "README.md",
            "verify.py",
            "bodies.bin",
            "records.json",
            "probe/Cargo.toml",
            "probe/Cargo.lock",
            "probe/base/Cargo.toml",
            "probe/base/src/lib.rs",
            "probe/node/Cargo.toml",
            "probe/node/src/lib.rs",
            "probe/hl/Cargo.toml",
            "probe/hl/src/main.rs",
        ):
            self.assertIn(req, listed)

        raw = RECORDS_PATH.read_text(encoding="utf-8")
        for tok in ("/home/", "/srv/", "/tmp/", "python3", "hostname", "gh" + "p_", "PRIVATE " + "KEY-----"):
            self.assertNotIn(tok, raw, f"Unexpected host/secret leak {tok!r} in records.json")

    def test_schema_records_and_staged_coverage(self) -> None:
        d = self.doc
        self.assertEqual(d["packet_id"], "RE-001-i3906-foundation-l1map-filter-collect-pair")
        self.assertEqual(d["issue"], "#3906")
        self.assertEqual(d["component"], "foundation")
        self.assertEqual(d["target_sha256"], TARGET_SHA256)

        s = d["summary"]
        self.assertEqual(s["window_count"], 2)
        self.assertEqual(s["bytes_total"], 1126)
        self.assertEqual(s["raw_equal_bytes_total"], 1083)
        self.assertEqual(s["relocation_count_total"], 12)
        self.assertEqual(s["non_reloc_diff_bytes_total"], 0)
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), s["bodies_sha256"])

        recs = d["records"]
        self.assertEqual(len(recs), 2)
        expected = [
            (0x5A329E0, 0x5A32BD9, 505, 498, 2),
            (0x5B7CA10, 0x5B7CC7D, 621, 585, 10),
        ]
        for rec, (es, ee, elen, eraw, erel) in zip(recs, expected):
            self.assertIsInstance(rec["start"], int)
            self.assertIsInstance(rec["end"], int)
            self.assertIsInstance(rec["source_offset"], int)
            self.assertEqual((rec["start"], rec["end"], rec["length"]), (es, ee, elen))
            self.assertEqual(rec["raw_equal_bytes"], eraw)
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)
            self.assertEqual(rec["relocation_count"], erel)
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["offset"], int)
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["width"], int)
                self.assertEqual(rel["width"], 4)

        # Post-promotion-safe registry overlap check + staged byte_progress.load_coverage()
        reg = byte_progress.load_registry(ROOT)
        for rec in recs:
            overlaps = [
                w for w in reg.get("windows", [])
                if (int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])) < rec["end"]
                and rec["start"] < (int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]))
            ]
            if overlaps:
                self.assertEqual(len(overlaps), 1)
                os_ = int(overlaps[0]["start"], 16) if isinstance(overlaps[0]["start"], str) else int(overlaps[0]["start"])
                oe_ = int(overlaps[0]["end"], 16) if isinstance(overlaps[0]["end"], str) else int(overlaps[0]["end"])
                self.assertEqual((os_, oe_), (rec["start"], rec["end"]))

        if find_target_binary() is not None:
            pkt_rel = "research/work-items/RE-001-i3906-foundation-l1map-filter-collect-pair/records.json"
            bin_rel = "research/work-items/RE-001-i3906-foundation-l1map-filter-collect-pair/bodies.bin"
            staged_windows = []
            for idx, rec in enumerate(recs):
                staged_windows.append({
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
                    "relocations": {
                        "path": pkt_rel,
                        "pointer": ["records", idx, "relocations"],
                    },
                    "source_kind": "rustc 1.95.0 thin-LTO compiled object",
                    "boundary_basis": "Exact node #115 .text .eh_frame FDE",
                    "evidence": pkt_rel,
                })
            comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
            work_dir = ROOT / "work"
            work_dir.mkdir(exist_ok=True)
            staged = {
                "schema_version": reg.get("schema_version", 1),
                "targets": reg["targets"],
                "windows": staged_windows,
                "evidence_sha256": {
                    pkt_rel: sha256_file(RECORDS_PATH),
                    bin_rel: sha256_file(BODIES_PATH),
                },
            }
            with tempfile.TemporaryDirectory(dir=work_dir, prefix="stage_fnd_l1map_fc_") as td:
                td_path = Path(td)
                (td_path / "provenance").mkdir(parents=True)
                shutil.copy2(ROOT / "provenance" / "artifacts.json", td_path / "provenance" / "artifacts.json")
                target_rel = reg["targets"]["node115"]["path"]
                dst_bin = td_path / target_rel
                dst_bin.parent.mkdir(parents=True, exist_ok=True)
                src_bin = Path(find_target_binary())
                try:
                    os.link(src_bin, dst_bin)
                except OSError:
                    shutil.copy2(src_bin, dst_bin)
                dst_pkt = td_path / "research" / "work-items" / "RE-001-i3906-foundation-l1map-filter-collect-pair"
                dst_pkt.mkdir(parents=True, exist_ok=True)
                shutil.copy2(RECORDS_PATH, dst_pkt / "records.json")
                shutil.copy2(BODIES_PATH, dst_pkt / "bodies.bin")
                sp = td_path / "staged.json"
                sp.write_text(json.dumps(staged), encoding="utf-8")
                cov = byte_progress.load_coverage(td_path, "staged.json", comps)
                f = cov["components"]["foundation"]
                self.assertEqual(f["windows"], 2)
                self.assertEqual(f["bytes"], 1126)
                self.assertEqual(f["raw_equal_bytes"], 1083)

    def test_live_rebuild_double_build_and_readonly(self) -> None:
        target = find_target_binary()
        if target is None:
            self.skipTest("hl-node-115 binary not present locally")
        tracked = [RECORDS_PATH, BODIES_PATH, MANIFEST_PATH, README_PATH]
        before = [(p.stat().st_mtime_ns, sha256_file(p)) for p in tracked]

        cmd = [sys.executable, "-O", "-B", str(VERIFY_PY), "--binary", target]
        has_rust195 = False
        if shutil.which("rustup"):
            r = subprocess.run(["rustup", "which", "--toolchain", "1.95.0", "cargo"], capture_output=True, text=True)
            has_rust195 = r.returncode == 0 and bool(r.stdout.strip())
        if has_rust195:
            cmd.append("--rebuild")
            if os.environ.get("HL_DOUBLE_BUILD") == "1":
                cmd.append("--double-build")
        res = subprocess.run(
            cmd,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"verify.py failed:\n{res.stdout}\n{res.stderr}")
        expected_prefix = "PASS " if has_rust195 else "STATIC_OK "
        self.assertIn(expected_prefix + "RE-001-i3906-foundation-l1map-filter-collect-pair", res.stdout)

        after = [(p.stat().st_mtime_ns, sha256_file(p)) for p in tracked]
        self.assertEqual(before, after, "verify.py mutated tracked files in read-only mode!")


if __name__ == "__main__":
    unittest.main()
