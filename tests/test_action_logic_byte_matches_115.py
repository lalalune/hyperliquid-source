"""Tests for RE-010-node115-action-logic-byte-matches."""

from __future__ import annotations

import copy
import hashlib
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO
    / "research"
    / "work-items"
    / "RE-010-node115-action-logic-byte-matches"
)

sys.path.insert(0, str(REPO / "tools"))
import verify_packets as vp  # noqa: E402


class TestActionLogicByteMatches115(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("17/17 relocation-qualified, 3426 B (3082 raw-equal, 1 100%-raw", proc.stdout)
        self.assertIn("l1-shared 7w/2023B, action-wire 10w/1403B", proc.stdout)
        self.assertIn("5/5 negative controls rejected", proc.stdout)

    def test_nonce_cross_check_has_one_owner_and_no_second_claim(self) -> None:
        verify = runpy.run_path(str(PACKET_DIR / "verify.py"))
        claims = verify["_nonce_claims"]
        windows = json.loads((PACKET_DIR / "records.json").read_bytes())["windows"]
        nonce = PACKET_DIR.parent / "RE-010-node115-l1-shared-nonce-set-byte-matches"
        doc = json.loads((nonce / "records.json").read_bytes())
        registry = verify["bp"].load_registry(REPO)["windows"]
        owners = [w for w in registry if w["start"] == 0x4227D30]
        self.assertEqual(len(owners), 1)
        wrong_source = copy.deepcopy(owners[0])
        wrong_source.get("prior_candidate", wrong_source)["source"]["body_sha256"] = "0" * 64
        for bad in ([], owners * 2, [wrong_source]):
            with self.assertRaisesRegex(AssertionError, "unverified nonce decoder"):
                claims(doc, windows, bad)
        # Mutate each generation, including both linked copies and the original object.
        generation = 0
        candidate = owners[0]
        while True:
            for field in ("source", "component"):
                wrong = copy.deepcopy(owners[0])
                current = wrong
                for _ in range(generation):
                    current = current["prior_candidate"]
                if field == "source":
                    current["source"]["offset"] += 1
                else:
                    current["component"] = "action-wire"
                with self.subTest(generation=generation, field=field), self.assertRaisesRegex(AssertionError, "unverified nonce decoder"):
                    claims(doc, windows, [wrong])
            if "prior_candidate" not in candidate:
                break
            candidate = candidate["prior_candidate"]
            generation += 1
        for key in ("id", "start", "target_body_sha256", "source_body_sha256", "relocations"):
            damaged = copy.deepcopy(doc)
            damaged["sibling"][key] = [] if key == "relocations" else 0
            with self.subTest(key=key), self.assertRaisesRegex(AssertionError, "unverified nonce decoder"):
                claims(damaged, windows, registry)
        doc["records"].append(copy.deepcopy(doc["sibling"]))
        doc["sibling"]["nested"] = {"start": 0x4227D31, "size": 8}
        intervals = []
        verify["_collect_json_intervals"](claims(doc, windows, registry), intervals)
        self.assertCountEqual(intervals, [
            (0x2923C30, 0x2923D91), (0x5B07C50, 0x5B07DB1),
            (0x4227D30, 0x4227E81), (0x4227D31, 0x4227D39),
        ])

    def test_records_attribution_and_licenses(self) -> None:
        records = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        sm = records["summary"]
        self.assertEqual(sm["windows"], 17)
        self.assertEqual(sm["total_bytes"], 3426)
        self.assertEqual(sm["raw_equal_bytes"], 3082)
        self.assertEqual(sm["raw_equal_windows"], 1)
        self.assertEqual(sm["by_component"]["l1-shared"]["windows"], 7)
        self.assertEqual(sm["by_component"]["l1-shared"]["bytes"], 2023)
        self.assertEqual(sm["by_component"]["action-wire"]["windows"], 10)
        self.assertEqual(sm["by_component"]["action-wire"]["bytes"], 1403)

        for w in records["windows"]:
            self.assertNotIn("dependency", w)
            self.assertIn(w["component"], ("l1-shared", "action-wire"))
            sym = w["compiled_section"]
            for bad in ("drop_in_place", "core::", "alloc::", "std::", "hashbrown"):
                self.assertNotIn(bad, sym)
            for rel in w["relocations"]:
                self.assertEqual(rel["width"], 4)
                self.assertIn(rel["kind"], (2, 4, 9))
                self.assertNotIn("relaxation", rel)

        licenses = json.loads((PACKET_DIR / "licenses.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(licenses), 15)
        for pkg, spdx in licenses.items():
            self.assertNotEqual(spdx, "UNKNOWN", msg=f"unknown license for {pkg}")
            self.assertTrue(
                any(tok in spdx for tok in ("MIT", "Apache-2.0", "Unlicense", "BSD")),
                msg=f"non-permissive license for {pkg}: {spdx}",
            )

    def test_manifest_and_packet_hygiene(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'jem_serde/Cargo.lock', 'jem_serde/Cargo.toml', 'jem_serde/src/main.rs', 'licenses.json', 'records.json', 'std_logic/e2b_lib.rs', 'std_logic/main.rs', 'verify.py'})
        proc = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        entries = vp.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual(len(entries), 10)
        for digest, rel in entries:
            target = vp.resolved(REPO, PACKET_DIR, rel)
            self.assertTrue(target.is_file(), msg=f"missing manifest file {rel}")
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), digest, msg=f"digest mismatch {rel}")
        self.assertFalse(list(PACKET_DIR.rglob("__pycache__")))
        self.assertFalse(list(PACKET_DIR.rglob("*.pyc")))


if __name__ == "__main__":
    unittest.main()
