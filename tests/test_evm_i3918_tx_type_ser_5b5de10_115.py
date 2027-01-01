from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3918-evm-tx-type-ser-5b5de10"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class TestEvmTxTypeSer5b5de10(unittest.TestCase):
    def test_manifest_complete_and_valid(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-tx-type-ser-5b5de10/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'jem/Cargo.toml', 'records.json', 'src/lib.rs', 'src/main.rs', 'verify.py'])
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 8)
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
        self.assertIn("0x5b5de10..0x5b5dfde", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)

    def test_records_schema_and_zero_overlaps_or_exact_registration(self) -> None:
        doc = json.loads((PKT / "records.json").read_text())
        self.assertEqual(doc["windows_total"], 1)
        w = doc["windows"][0]
        self.assertEqual(w["start"], 0x5B5DE10)
        self.assertEqual(w["end"], 0x5B5DFDE)
        self.assertEqual(w["length"], 462)
        self.assertEqual(len(w["relocations"]), 13)
        for rel in w["relocations"]:
            self.assertIsInstance(rel["kind"], int)
            self.assertEqual(rel["width"], 4)

        reg = byte_progress.load_registry(ROOT)
        overlaps = [
            rw
            for rw in reg["windows"]
            if not (rw["end"] <= w["start"] or rw["start"] >= w["end"])
        ]
        # Pre-registration: 0 overlaps; post-registration: exact single matching entry
        if overlaps:
            self.assertEqual(len(overlaps), 1)
            self.assertEqual(overlaps[0]["start"], w["start"])
            self.assertEqual(overlaps[0]["end"], w["end"])


if __name__ == "__main__":
    unittest.main()
