"""RE-009 #3910 Wave 3: snapshot-drops (0x2480b30, 0x24832e0 -> 100%),
route-release (0x2ddea30 -> 100%, +0x2c 0x1697b60 across 5 windows, 0x1697b60 -> 100%),
and 3 shared direct storage callees (0x26e2a80, 0x231e050, 0x43034f0 -> 100%)."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-reference-fixes-wave3"
REF_CHECK = ROOT / "research/work-items/RE-009-i3910-storage-reference-check"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

BASELINE_EQ = {
    "0x2480b30": 6,
    "0x24832e0": 6,
    "0x2ddea30": 7,
    "0x51b2d90": 5,
    "0x5b0a510": 3,
    "0x5b0d4b0": 5,
    "0x5b27940": 5,
}
IMPROVED_EQ = {
    "0x2480b30": 7,
    "0x24832e0": 7,
    "0x2ddea30": 8,
    "0x51b2d90": 6,
    "0x5b0a510": 4,
    "0x5b0d4b0": 6,
    "0x5b27940": 6,
}


def snapshot_packet_state():
    state = {}
    for p in sorted(PACKET.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(PACKET).as_posix()
        st = p.stat()
        state[rel] = (hashlib.sha256(p.read_bytes()).hexdigest(), st.st_mtime_ns)
    return state


class TestStorageI3910ReferenceFixesWave3(unittest.TestCase):
    def test_manifest_paths_and_self_test(self):
        self.assertTrue(TARGET.is_file(), "node #115 binary missing")
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-reference-fixes-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'comparison.json', 'harness/route-release/Cargo.lock', 'harness/route-release/Cargo.toml', 'harness/route-release/src/lib.rs', 'harness/route-release/src/main.rs', 'harness/shared-callees/Cargo.lock', 'harness/shared-callees/Cargo.toml', 'harness/shared-callees/main.rs', 'harness/snapshot-drops/drops.rs', 'records.json', 'verify.py'])
        entries = [
            line.split("  ", 1)
            for line in manifest.read_text().splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(entries), 10)
        for digest, rel in entries:
            fp = PACKET / rel
            self.assertTrue(fp.is_file(), f"missing manifest entry: {rel}")
            self.assertEqual(hashlib.sha256(fp.read_bytes()).hexdigest(), digest, rel)
            if fp.suffix in (".py", ".rs", ".toml", ".md", ".json", ".log", ".lock"):
                txt = fp.read_text(errors="replace")
                for bad in ("/home/shaw/", "/srv/work/", "/tmp/"):
                    self.assertNotIn(bad, txt, f"path leak {bad} in {rel}")

        res = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "verify.py"), "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"{res.stdout}\n{res.stderr}")
        self.assertIn("CHECK PASS: 14 windows, 4393 B, 148/158 non-cell equal (+0 cell), 10/14 at 100.00%", res.stdout)
        self.assertIn("SELF-TEST PASS: 4/4 mutation controls rejected", res.stdout)

    def test_monotone_improvement_vs_live_reference_check(self):
        live_rows = (
            json.loads((REF_CHECK / "records.json").read_text())
            + json.loads((REF_CHECK / "added.json").read_text())
        )
        live_by_start = {r["start"]: r for r in live_rows}
        comp = json.loads((PACKET / "comparison.json").read_text())
        self.assertEqual(comp["target"]["sha256"], TARGET_SHA256)
        by_start = {w["start"]: w for w in comp["windows"]}
        self.assertEqual(len(by_start), 14)

        same = {"code", "data", "symbol", "location", "table"}
        closed_vs_baseline = 0
        for addr, base_eq in BASELINE_EQ.items():
            self.assertIn(addr, live_by_start)
            live_eq = sum(
                1 for f in live_by_start[addr]["fields"]
                if f["class"] != "cell" and f["class"] in same
            )
            got_eq = by_start[addr]["equal_non_cell"]
            self.assertEqual(got_eq, IMPROVED_EQ[addr], addr)
            self.assertGreater(got_eq, base_eq, addr)
            self.assertGreaterEqual(got_eq, live_eq, addr)
            closed_vs_baseline += got_eq - base_eq
        self.assertEqual(closed_vs_baseline, 7)

        for full_addr in (
            "0x2480b30", "0x24832e0", "0x2428410", "0x2428930", "0x230af10",
            "0x2ddea30", "0x1697b60", "0x26e2a80", "0x231e050", "0x43034f0",
        ):
            w = by_start[full_addr]
            self.assertEqual(w["equal_non_cell"], w["total_non_cell"], full_addr)

    def test_offline_rebuild_and_read_only_guard(self):
        before = snapshot_packet_state()
        env = dict(os.environ)
        res = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "verify.py"), "--rebuild"],
            capture_output=True,
            text=True,
            env=env,
        )
        after = snapshot_packet_state()
        self.assertEqual(res.returncode, 0, f"{res.stdout}\n{res.stderr}")
        self.assertEqual(before, after, "--rebuild mutated tracked packet files or mtimes!")
        self.assertIn("REBUILD PASS (trial 1): bit-identical bodies.bin", res.stdout)
        self.assertIn("UNIT TEST snapshot-drops: 2/2 passed", res.stdout)
        self.assertIn("UNIT TEST shared-callees: 3/3 passed", res.stdout)
        self.assertIn("UNIT TEST route-release: 1/1 passed", res.stdout)
        self.assertIn("COMPILED NEGATIVE ctl_split_vec_drop rejected", res.stdout)
        self.assertIn("COMPILED NEGATIVE ctl_fake_db rejected", res.stdout)
        self.assertIn("COMPILED NEGATIVE ctl_single_layout rejected", res.stdout)
        self.assertIn("ALL REBUILD CHECKS PASS (strictly read-only)", res.stdout)


if __name__ == "__main__":
    unittest.main()
