from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3918-evm-instruction-table-closure"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class TestEvmInstructionTableClosure115(unittest.TestCase):
    def test_manifest_complete_and_valid(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bin_bh/Cargo.toml', 'bin_bh/src/main.rs', 'bin_sd/Cargo.toml', 'bin_sd/src/main.rs', 'bodies.bin', 'records.json', 'sg.sh', 'up_bh/Cargo.toml', 'up_bh/src/lib.rs', 'up_sd/Cargo.toml', 'up_sd/src/lib.rs', 'verify.py'])
        manifest = PKT / "MANIFEST.sha256"
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 15)
        for expected, rel in entries:
            self.assertNotIn("__pycache__", rel)
            p = PKT / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), expected, rel)

    def test_verify_static_and_mutation_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0x2991290..0x2991cbb", proc.stdout)
        self.assertIn("0x2991cc0..0x29926eb", proc.stdout)
        self.assertIn("0x2995350..0x29956b5", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)
        self.assertIn("18 byte-mutation controls rejected", proc.stdout)

    def test_records_schema_and_zero_overlaps_or_exact_registration(self) -> None:
        doc = json.loads((PKT / "records.json").read_text())
        self.assertEqual(doc["windows_total"], 3)
        self.assertEqual(doc["bytes_total"], 6075)
        self.assertEqual(doc["raw_equal_bytes_total"], 5879)
        reg = byte_progress.load_registry(ROOT)
        expected = [
            (0x2991290, 0x2991CBB, 2603, 23),
            (0x2991CC0, 0x29926EB, 2603, 23),
            (0x2995350, 0x29956B5, 869, 3),
        ]
        for w, (exp_s, exp_e, exp_len, exp_rels) in zip(doc["windows"], expected):
            self.assertEqual((w["start"], w["end"], w["length"]), (exp_s, exp_e, exp_len))
            self.assertEqual(len(w["relocations"]), exp_rels)
            for rel in w["relocations"]:
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["type"], int)
                self.assertEqual(rel["width"], 4)
            overlaps = [
                rw
                for rw in reg["windows"]
                if not (rw["end"] <= w["start"] or rw["start"] >= w["end"])
            ]
            if overlaps:
                self.assertEqual(len(overlaps), 1)
                self.assertEqual((overlaps[0]["start"], overlaps[0]["end"]), (exp_s, exp_e))


if __name__ == "__main__":
    unittest.main()
