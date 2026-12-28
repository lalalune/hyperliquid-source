"""Verification tests for RE-010-i3919-exchange-from-iter-and-clone-wave2 (node #115, Issue #3919)."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from verify_packets import parse_manifest, resolved  # noqa: E402


class TestExchangeFromIterAndCloneWave2115(unittest.TestCase):
    def test_manifest_sha256_and_no_runtime_version_drift(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'comparison.json', 'main.rs', 'placed.bin', 'unlinked.bin', 'verify.py'])
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(rows), 8)
        for expected_digest, rel in rows:
            target = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, f"Unresolved manifest row: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_digest, f"Digest mismatch for {rel}")
        doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target"]["sha256"], TARGET_SHA256)
        self.assertNotIn("python_version", json.dumps(doc))
        self.assertNotIn("capstone_version", json.dumps(doc))

    def test_verify_check_and_negative_controls_under_dash_O(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "CHECK_PASS")
        sm = out["summary"]
        self.assertEqual(sm["windows"], 9)
        self.assertEqual(sm["total_bytes"], 2834)
        self.assertEqual(sm["non_relocation_diffs_total"], 0)
        self.assertEqual(sm["raw_equal_windows_after"], 1)
        self.assertEqual(sm["relocations_placed"], 41)
        self.assertEqual(sm["shift8_controls_failed"], sm["relocations_placed"])
        self.assertEqual(sm["bitflip_controls_failed"], sm["windows"])
        self.assertEqual(sm["va_shift1_controls_failed"], sm["windows"])
        self.assertEqual(sm["reversibility_verified"], sm["windows"])

    def test_placed_bodies_and_staged_byte_progress_load_coverage(self) -> None:
        doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        unlinked_all = (PACKET / "unlinked.bin").read_bytes()
        placed_all = (PACKET / "placed.bin").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ttext = [s for s in sections(target) if s["name"] == ".text"][0]

        staged_windows = []
        for idx, rec in enumerate(doc["records"]):
            s, sz = rec["start"], rec["size"]
            tbody = target[
                ttext["offset"] + s - ttext["address"] : ttext["offset"] + s - ttext["address"] + sz
            ]
            ubody = unlinked_all[rec["unlinked_offset"] : rec["unlinked_offset"] + sz]
            pbody = placed_all[rec["placed_offset"] : rec["placed_offset"] + sz]
            rem = rec["remaining_relocations"]
            cmp = bp.compare(tbody, pbody, rem)
            self.assertTrue(cmp["relocation_qualified"], rec["id"])
            self.assertEqual(cmp["non_relocation_difference_offsets"], [], rec["id"])

            patched = bytearray(ubody)
            for f in rec["fields"]:
                off = f["offset"]
                disp = f["destination"] + f["addend"] - (s + off)
                struct.pack_into("<i", patched, off, disp)
            self.assertEqual(bytes(patched), pbody, rec["id"])

            staged_windows.append({
                "id": rec["id"],
                "label": rec["label"],
                "component": "exchange",
                "target": "node115",
                "start": s,
                "end": s + sz,
                "target_body_sha256": rec["target_body_sha256"],
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 clean-room rebuild",
                "source": {
                    "path": "research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/placed.bin",
                    "encoding": "binary",
                    "offset": rec["placed_offset"],
                    "body_sha256": rec["placed_body_sha256"],
                },
                "evidence": "research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/comparison.json",
                "relocations": (
                    None if not rem else {
                        "path": "research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/comparison.json",
                        "pointer": ["records", idx, "relocations"],
                    }
                ),
            })

        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = bp.load_registry(ROOT)
        staged_reg = {k: v for k, v in reg.items() if k not in ("windows", "evidence_sha256", "shards")}
        staged_reg["windows"] = staged_windows
        staged_reg["evidence_sha256"] = {
            "research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/placed.bin": hashlib.sha256(placed_all).hexdigest(),
            "research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/comparison.json": hashlib.sha256(
                (PACKET / "comparison.json").read_bytes()
            ).hexdigest(),
        }
        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_dir) as td:
            p = Path(td) / "staged.json"
            p.write_text(json.dumps(staged_reg), encoding="utf-8")
            cov = bp.load_coverage(ROOT, p.relative_to(ROOT).as_posix(), comps)
        cc = cov["components"]["exchange"] if "components" in cov else cov["by_component"]["exchange"]
        self.assertEqual(cc["bytes"], 2834)
        self.assertEqual(cc["relocation_qualified_windows"], 9)
        self.assertEqual(cc["raw_equal_windows"], 1)
        self.assertEqual(cc["raw_equal_bytes"], 2762)


if __name__ == "__main__":
    unittest.main()
