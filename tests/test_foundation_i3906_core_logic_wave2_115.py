"""Tests for RE-001-i3906-foundation-core-logic-wave2 (Issue #3906, node #115)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-001-i3906-foundation-core-logic-wave2"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
import verify_packets  # noqa: E402


class TestFoundationCoreLogicWave2115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-core-logic-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/ext/Cargo.toml', 'harness/ext/src/lib.rs', 'records.json', 'verify.py'])
        rows = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual(len(rows), 10)
        for want, rel in rows:
            p = (PACKET_DIR / rel).resolve()
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(
                hashlib.sha256(p.read_bytes()).hexdigest(),
                want,
                f"Digest mismatch for {rel}",
            )

    def test_verify_self_test_and_negative_controls(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-O", "-B", str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO_ROOT,
            text=True,
        )
        data = json.loads(out)
        s = data["summary"]
        self.assertEqual(s["window_count"], 10)
        self.assertEqual(s["total_bytes"], 1332)
        self.assertEqual(s["relocation_bytes"], 308)
        self.assertEqual(s["relocation_count"], 77)
        self.assertEqual(s["non_relocation_bytes"], 1024)
        self.assertEqual(s["non_relocation_diffs"], 0)
        neg = data["negative_controls"]
        self.assertEqual(neg["bit_flip_rejected"], 10)
        self.assertEqual(neg["reloc_shift_rejected"], 10)
        self.assertEqual(neg["bad_kind_rejected"], 10)
        self.assertEqual(neg["truncation_rejected"], 10)

    def test_direct_target_comparison_and_staged_registry_safety(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        blob = (PACKET_DIR / "bodies.bin").read_bytes()
        img = (REPO_ROOT / "artifacts/node/115/hl-node").read_bytes()
        text = [s for s in sections(img) if s["name"] == ".text"][0]
        for rec in doc["records"]:
            body = blob[rec["source_offset"] : rec["source_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            t_off = text["offset"] + rec["start"] - text["address"]
            tgt = img[t_off : t_off + rec["size"]]
            self.assertEqual(hashlib.sha256(tgt).hexdigest(), rec["target_body_sha256"])
            cmp = byte_progress.compare(body, tgt, rec["relocations"])
            self.assertTrue(cmp["relocation_qualified"])
            self.assertEqual(cmp["non_relocation_difference_offsets"], [])

        # Sharded-registry & post-promotion-safe overlap + staged load_coverage verification
        reg = byte_progress.load_registry(REPO_ROOT)
        existing_spans = [(int(w["start"]), int(w["end"])) for w in reg["windows"]]
        existing_exact = set(existing_spans)
        staged = dict(reg)
        staged.pop("shards", None)
        staged_windows = []
        pkt_rel = "research/work-items/RE-001-i3906-foundation-core-logic-wave2/records.json"
        for idx, rec in enumerate(doc["records"]):
            s0, e0 = int(rec["start"]), int(rec["end"])
            # Reject any partial overlap with ANY of the ~84k sharded windows
            for es, ee in existing_spans:
                if (s0, e0) == (es, ee):
                    continue
                self.assertFalse(
                    s0 < ee and es < e0,
                    f"Partial overlap for {rec['id']} (0x{s0:x}..0x{e0:x}) vs (0x{es:x}..0x{ee:x})",
                )
            staged_windows.append(
                {
                    "id": rec["id"],
                    "label": rec["label"],
                    "component": "foundation",
                    "target": "node115",
                    "start": s0,
                    "end": e0,
                    "target_body_sha256": rec["target_body_sha256"],
                    "source": {
                        "path": "research/work-items/RE-001-i3906-foundation-core-logic-wave2/bodies.bin",
                        "encoding": "binary",
                        "offset": rec["source_offset"],
                        "body_sha256": rec["source_body_sha256"],
                    },
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 first-party rebuild",
                    "evidence": pkt_rel,
                    "relocations": {
                        "path": pkt_rel,
                        "pointer": ["records", idx, "relocations"],
                    },
                }
            )
        staged["windows"] = staged_windows
        bodies_rel = "research/work-items/RE-001-i3906-foundation-core-logic-wave2/bodies.bin"
        staged["evidence_sha256"] = {
            pkt_rel: hashlib.sha256((PACKET_DIR / "records.json").read_bytes()).hexdigest(),
            bodies_rel: hashlib.sha256((PACKET_DIR / "bodies.bin").read_bytes()).hexdigest(),
        }
        comp_doc = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))
        components = comp_doc["components"]
        work_dir = REPO_ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="s1f_w2_stage_", dir=work_dir) as td:
            reg_path = Path(td) / "byte-windows.json"
            reg_path.write_text(json.dumps(staged), encoding="utf-8")
            cov = byte_progress.load_coverage(REPO_ROOT, reg_path, components)
            f_entry = cov['components']["foundation"]
            self.assertEqual(f_entry['windows'], 10)
            self.assertEqual(f_entry['bytes'], 1332)
        self.assertIsInstance(existing_exact, set)

if __name__ == "__main__":
    unittest.main()
