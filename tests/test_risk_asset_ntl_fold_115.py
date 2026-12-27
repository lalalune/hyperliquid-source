"""Node 115 per-asset notional fold 0x37c1480: extent-mismatch candidate is recorded honestly."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-asset-ntl-fold"
CRATE = ROOT / "src" / "node115-risk-asset-ntl-fold"
EXPECTED = ("0/1 complete FDEs relocation-qualified (0 raw-equal), 616 target bytes, "
            "0 raw-equal bytes, 0 non-relocation differences, 1 unmatched, "
            "0 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0; the workspace has no external dependencies."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class AssetNtlFold115Test(unittest.TestCase):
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
        self.assertEqual((rec["start"], rec["end"], rec["status"]), (0x37C1480, 0x37C16E8, "unmatched-extent"))
        self.assertEqual((rec["built_bytes"], rec["target_fde_bytes"]), (675, 616))
        self.assertIsNone(rec["relocations"])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        for window in windows:
            if window["id"] == rec["id"]:
                # Superseded by an exact body, which must not be compared as a mismatch.
                window, = packet_rows(ROOT, [window], "RE-007-node115-asset-notional-folds")
                self.assertNotIn("comparison_mode", window)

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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-asset-ntl-fold/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-asset-ntl-fold/README.md', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/bodies.bin', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/offline.log', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/packet.json', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/records.json', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/register.py', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/shape.py', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/verify.py', 'src/node115-risk-asset-ntl-fold/Cargo.lock', 'src/node115-risk-asset-ntl-fold/Cargo.toml', 'src/node115-risk-asset-ntl-fold/bin/Cargo.toml', 'src/node115-risk-asset-ntl-fold/bin/src/main.rs', 'src/node115-risk-asset-ntl-fold/fold/Cargo.toml', 'src/node115-risk-asset-ntl-fold/fold/src/lib.rs', 'src/node115-risk-asset-ntl-fold/l1map/Cargo.toml', 'src/node115-risk-asset-ntl-fold/l1map/src/lib.rs', 'tests/test_risk_asset_ntl_fold_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 12)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
