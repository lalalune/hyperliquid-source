"""Unit tests and corruption controls for RE-010-node115-dispatch-arm-emulation."""
from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-dispatch-arm-emulation"
EMULATE = PACKET / "emulate.py"
VECTORS = PACKET / "vectors.tsv"
OFFLINE_LOG = PACKET / "offline.log"
MANIFEST = PACKET / "MANIFEST.sha256"


class ActionDispatchBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256_entries_match(self) -> None:
        lines = [l.strip() for l in MANIFEST.read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 4)
        seen = set()
        for line in lines:
            expected_hex, rel_name = line.split(None, 1)
            target = PACKET / rel_name
            self.assertTrue(target.is_file(), f"missing manifest entry {rel_name}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_hex, f"sha256 mismatch for {rel_name}")
            seen.add(rel_name)
        self.assertTrue({"emulate.py", "vectors.tsv", "README.md", "offline.log"}.issubset(seen))

    def test_emulate_check_passes_against_node115(self) -> None:
        for flags in ([], ["-O"]):
            proc = subprocess.run(
                [sys.executable, *flags, str(EMULATE), "--check"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"flags={flags}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertIn("G guard vectors 66", proc.stdout)
            self.assertIn("P populated wrapper vectors 68", proc.stdout)
            self.assertIn("A vectors 1520, B wrappers 276 (complete 276, residual 0), controls 16", proc.stdout)
            self.assertEqual(proc.stdout, OFFLINE_LOG.read_text(encoding='utf-8'), f"offline.log mismatch for flags={flags}")

    def test_corrupted_vectors_rejected(self) -> None:
        raw = VECTORS.read_text(encoding='utf-8')
        self.assertIn("0x2c05c70", raw)
        corrupted = raw.replace("0x2c05c70", "0x2c05c71", 1)
        self.assertNotEqual(raw, corrupted)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "vectors.tsv"
            bad.write_text(corrupted, encoding='utf-8')
            for flags in ([], ["-O"]):
                proc = subprocess.run(
                    [sys.executable, *flags, str(EMULATE), "--vectors", str(bad)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"corrupted vectors.tsv must fail under flags={flags}")
                self.assertIn("vectors.tsv differs from a fresh run", proc.stdout)


if __name__ == "__main__":
    unittest.main()
