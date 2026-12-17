"""Verification tests for RE-015-i3909-data-init-unwind-closure (node #115 constants)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3909-data-init-unwind-closure"


class ConstantsDataInitUnwindClosureTests(unittest.TestCase):
    def test_manifest_sha256_complete(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 4)
        for ln in lines:
            expected, rel = ln.split(None, 1)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), expected, f"sha256 mismatch for {rel}")

    def test_audit_self_test_and_corruption_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "audit.py"), "--self-test"],
            cwd=str(ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        out = json.loads(proc.stdout)
        s = out["summary"]
        self.assertEqual(s["cgu_fde_count"], 40)
        self.assertEqual(s["cgu_unaccounted_bytes"], 0)
        self.assertEqual(s["cgu_relro_bytes_accounted"], 1896)
        self.assertEqual(s["cgu_relro_unaccounted_bytes"], 0)
        self.assertEqual(s["total_constants_scope_fdes"], 72)
        self.assertEqual(s["lsdas_verified"], 25)
        self.assertEqual(s["lsda_call_sites_verified"], 104)
        self.assertEqual(s["lsda_landing_pads_verified"], 55)
        self.assertEqual(s["pic_jump_tables_verified"], 27)
        self.assertEqual(s["cgu_vtables_verified"], 6)
        self.assertEqual(s["cgu_first_party_locations_verified"], 5)
        self.assertEqual(s["cross_cgu_relro_str_tables_verified"], 9)
        self.assertEqual(s["got_slots_verified"], 9)
        self.assertEqual(s["static_config_data_bytes"], 88)
        self.assertEqual(s["static_config_bss_bytes"], 0)
        self.assertEqual(s["static_config_got_caller_fdes"], 188)
        self.assertEqual(s["factor_table_rodata_bytes"], 632)
        self.assertEqual(s["factor_table_caller_fdes"], 1)
        self.assertEqual(out["negative_controls"]["controls_run"], 6)
        self.assertEqual(out["negative_controls"]["controls_rejected"], 6)


if __name__ == "__main__":
    unittest.main()
