"""Unit tests for RE-011-i3921-info-api-json-serializers-wave2-115 (Node #115)."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research" / "work-items" / "RE-011-i3921-info-api-json-serializers-wave2-115"
HL_NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestInfoApiJsonSerializersWave2115(unittest.TestCase):
    def test_manifest_and_pinned_verification(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3921-info-api-json-serializers-wave2-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'comparison.json', 'src/lib.rs', 'src/main.rs', 'verify.py'])
        self.assertTrue(manifest.is_file())
        entries = [
            line.split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(entries), 8)
        for expected_sha, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"missing manifest file: {rel}")
            actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"SHA-256 mismatch for {rel}")

        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "verify.py"), "--verify"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"verify.py --verify failed:\n{proc.stdout}\n{proc.stderr}")
        out = json.loads(proc.stdout)
        summary = out["summary"]
        self.assertEqual(summary["windows_total"], 11)
        self.assertEqual(summary["windows_raw_equal"], 0)
        self.assertEqual(summary["bytes_total"], 5919)
        self.assertEqual(summary["non_reloc_bytes_total"], 5123)
        self.assertEqual(summary["non_reloc_bytes_equal"], 5123)
        self.assertEqual(summary["non_reloc_diffs"], 0)
        self.assertEqual(summary["relocations_total"], 199)
        self.assertEqual(summary["relocations_placed"], 172)
        self.assertEqual(summary["raw_equal_bytes"], 5811)

    def test_zero_overlap_and_provenance(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["target_sha256"], TARGET_SHA256)
        self.assertEqual(comp["component"], "info-api")
        self.assertEqual(comp["issue"], 3921)
        self.assertEqual(len(comp["windows"]), 11)
        self.assertEqual(len(comp["records"]), 11)

        # Ensure zero runtime version fields in comparison.json
        for forbidden in ("rustc_version", "python_version", "hostname", "timestamp"):
            self.assertNotIn(forbidden, comp)

        reg = byte_progress.load_registry(ROOT)
        covered = [
            (
                int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
                int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
                w["id"],
            )
            for w in reg.get("windows", [])
        ]

        node_raw = HL_NODE.read_bytes()
        e_phoff = struct.unpack_from("<Q", node_raw, 32)[0]
        eph, epn = struct.unpack_from("<HH", node_raw, 54)
        segs = []
        for i in range(epn):
            pt, pf, po, pv, pp, pfs, pms, pa = struct.unpack_from("<IIQQQQQQ", node_raw, e_phoff + i * eph)
            if pt == 1:
                segs.append((pv, pv + pfs, po))

        def node_slice(va: int, sz: int) -> bytes:
            for s, e, o in segs:
                if s <= va < e:
                    return node_raw[o + (va - s) : o + (va - s) + sz]
            raise AssertionError(f"VA not mapped: {va:#x}")

        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        self.assertEqual(hashlib.sha256(bodies).hexdigest(), comp["bodies_sha256"])

        for rec, w in zip(comp["records"], comp["windows"]):
            s_va = int(w["start"], 16)
            e_va = int(w["end"], 16)
            self.assertEqual(rec["start"], s_va)
            self.assertEqual(rec["end"], e_va)
            for cs, ce, wid in covered:
                if cs < e_va and ce > s_va and not (cs == s_va and ce == e_va):
                    self.fail(f"{w['name']} ({s_va:#x}..{e_va:#x}) partially overlaps {wid} ({cs:#x}..{ce:#x})")
            self.assertEqual(w["non_reloc_diffs"], 0)
            self.assertTrue(w["relocation_qualified"])
            for r in w["relocations"]:
                if r["placed"]:
                    self.assertTrue(
                        r["provenance"].startswith(
                            ("registered_window:", "rela_dyn_got:", "rodata_unique:", "data_rel_ro_str:")
                        ),
                        f"unexpected provenance: {r['provenance']}",
                    )
            # Validate shard-registration record directly against byte_progress.compare!
            src = bodies[rec["source_offset"] : rec["source_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(src).hexdigest(), rec["source_body_sha256"])
            tgt = node_slice(s_va, rec["size"])
            byte_progress.compare(src, tgt, rec["relocations"])

    def test_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "verify.py"), "--verify"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        neg = json.loads(proc.stdout)["negative_controls"]
        self.assertTrue(neg["wrong_digest_rejected"])
        self.assertEqual(neg["shift_4b_failed"], 11)
        self.assertEqual(neg["bitflip_1b_failed"], 11)
        self.assertEqual(neg["reloc_shift_8b_failed"], 172)
        self.assertEqual(neg["reloc_shift_8b_total"], 172)


if __name__ == "__main__":
    unittest.main()
