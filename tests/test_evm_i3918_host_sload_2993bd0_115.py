from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3918-evm-host-sload-2993bd0"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class TestEvmHostSload2993bd0(unittest.TestCase):
    def test_manifest_complete_and_valid(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-host-sload-2993bd0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'records.json', 'sg.sh', 'src/main.rs', 'up/Cargo.toml', 'up/src/lib.rs', 'verify.py'])
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 9)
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
        self.assertIn("0x2993bd0..0x2993fe2", proc.stdout)
        self.assertIn("0x2993ff0..0x2994402", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)

    def test_records_schema_and_zero_overlaps_or_exact_registration(self) -> None:
        doc = json.loads((PKT / "records.json").read_text())
        self.assertEqual(doc["windows_total"], 2)
        self.assertEqual(doc["bytes_total"], 2084)
        self.assertEqual(doc["raw_equal_bytes_total"], 2052)
        reg = byte_progress.load_registry(ROOT)
        for w, (exp_s, exp_e) in zip(
            doc["windows"], [(0x2993BD0, 0x2993FE2), (0x2993FF0, 0x2994402)]
        ):
            self.assertEqual((w["start"], w["end"], w["length"]), (exp_s, exp_e, 1042))
            self.assertEqual(len(w["relocations"]), 4)
            for rel in w["relocations"]:
                self.assertIsInstance(rel["kind"], int)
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
