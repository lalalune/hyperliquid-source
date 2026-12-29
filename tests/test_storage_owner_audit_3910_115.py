"""RE-009 #3910: owners of the node #115 windows credited to storage."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-owner-audit"


class StorageOwnerAuditTest(unittest.TestCase):
    def test_table_recomputes_and_registry_agrees(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "audit.py"), "--check"], cwd=ROOT,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, (PACKET / "offline.log").read_text())

    def test_foreign_location_in_the_segment_is_rejected(self):
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location("storage_owner_audit", PACKET / "audit.py")
        audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(audit)

        class Graph:
            files = dict([(audit.LOW, ["base/src/u.rs"]), (audit.HIGH, ["base/src/fu.rs"])])

        self.assertEqual(audit.check_segment(Graph), 2)
        Graph.files[audit.LOW + 1] = ["db/src/db_hub.rs"]
        with self.assertRaisesRegex(ValueError, "another crate"):
            audit.check_segment(Graph)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-owner-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'allocated.tsv', 'audit.py', 'audit.tsv', 'offline.log', 'registered.txt'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
