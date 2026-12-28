#!/usr/bin/env python3
"""Verify RE-002 #11391 + #11358 integrated hl-node release link-layout evidence packet."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11391-hl-node-link-layout"


class TestI11391HlNodeLinkLayout(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11391-hl-node-link-layout/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'code.json', 'code.py', 'compare_hl_node.py', 'hl-node-link-layout.json'])
        lines = [ln.strip() for ln in manifest.read_text().splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 3)
        for line in lines:
            digest, name = line.split(maxsplit=1)
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest,
                f"MANIFEST mismatch for {name}",
            )

    def test_committed_layout_and_cargo_profile(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "compare_hl_node.py"), "--check-committed"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("check-committed OK", proc.stdout)

    def test_fail_closed_self_test(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "compare_hl_node.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("self-test OK", proc.stdout)

    def test_no_machine_paths_in_packet(self) -> None:
        for p in sorted(PACKET.iterdir()):
            if p.is_file():
                text = p.read_text(errors="replace")
                self.assertNotIn("/home/shaw/", text, f"host path leak in {p.name}")
                self.assertNotIn("/srv/work/", text, f"boat work path leak in {p.name}")

    def test_committed_json_closes_three_i11391_gaps(self) -> None:
        doc = json.loads((PACKET / "hl-node-link-layout.json").read_text())
        cand = doc["candidate"]
        self.assertEqual(cand["link_compare_equal_count"], 19)
        self.assertEqual(cand["link_compare_total_fields"], 22)
        for field in ("alloc_section_order", "shstrtab_sha256", "comment"):
            self.assertIn(field, cand["link_compare_equal_fields"])
        self.assertTrue(cand["tls_aware_segment_sections_equal"])
        self.assertEqual(cand["tls_aware_segment_count"], 12)
        self.assertTrue(cand["dt_needed_set_equal"])
        self.assertEqual(cand["verneed_extra"], [])
        self.assertTrue(doc["lld_map_proof"]["gcc_except_table_before_rodata"])


if __name__ == "__main__":
    unittest.main()
