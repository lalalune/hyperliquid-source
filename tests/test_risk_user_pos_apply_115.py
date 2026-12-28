"""Node 115 per-user position event push 0x4487db0: extent-mismatch candidate is recorded honestly."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-user-pos-apply"
CRATE = ROOT / "src" / "node115-risk-user-pos-apply"
EXPECTED = ("0/1 complete FDEs relocation-qualified (0 raw-equal), 490 target bytes, "
            "0 raw-equal bytes, 0 non-relocation differences, 1 unmatched, "
            "0 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0 plus the locked indexmap/rayon/jemallocator sources already cached (no network)."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0 or not probe.stdout.startswith("rustc 1.95.0 "):
        return False
    fetch = subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--offline", "--manifest-path",
                            str(CRATE / "Cargo.toml")], capture_output=True, text=True, check=False)
    return fetch.returncode == 0


class UserPosApply115Test(unittest.TestCase):
    def test_committed_body_is_checked(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_record_is_an_extent_mismatch(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        rec = doc["records"][0]
        self.assertEqual((rec["start"], rec["end"], rec["status"]), (0x4487DB0, 0x4487F9A, "unmatched-extent"))
        self.assertEqual((rec["built_bytes"], rec["target_fde_bytes"]), (553, 490))
        self.assertIsNone(rec["relocations"])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        if ours:
            ours = packet_rows(ROOT, ours, "RE-007-node115-rest-order")
            self.assertNotIn("comparison_mode", ours[0])

    def test_corrupted_body_is_rejected(self):
        bodies = PACKET / "bodies.bin"
        original = bodies.read_bytes()
        try:
            bodies.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            self.assertNotEqual(run().returncode, 0)
        finally:
            bodies.write_bytes(original)

    def test_manifest_matches_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-user-pos-apply/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-user-pos-apply/README.md', 'research/work-items/RE-007-node115-risk-user-pos-apply/bodies.bin', 'research/work-items/RE-007-node115-risk-user-pos-apply/calls.py', 'research/work-items/RE-007-node115-risk-user-pos-apply/offline.log', 'research/work-items/RE-007-node115-risk-user-pos-apply/packet.json', 'research/work-items/RE-007-node115-risk-user-pos-apply/records.json', 'research/work-items/RE-007-node115-risk-user-pos-apply/register.py', 'research/work-items/RE-007-node115-risk-user-pos-apply/shape.py', 'research/work-items/RE-007-node115-risk-user-pos-apply/verify.py', 'src/node115-risk-user-pos-apply/Cargo.lock', 'src/node115-risk-user-pos-apply/Cargo.toml', 'src/node115-risk-user-pos-apply/src/main.rs', 'tests/test_risk_user_pos_apply_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 10)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
