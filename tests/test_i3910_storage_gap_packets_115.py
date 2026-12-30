"""Offline checks for the storage gap packets: suffix entry 0x51eb190 and the small data items (#3910)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
ENTRY = ITEMS / "RE-009-i3910-suffix-entry-or-insert"
DATA = ITEMS / "RE-009-i3910-small-data-items"
NODE = ROOT / "artifacts/node/115/hl-node"


class StorageGapPackets(unittest.TestCase):
    def test_manifests_cover_packets(self):
        for packet in (ENTRY, DATA):
            rows = dict(line.split("  ", 1)[::-1] for line in (packet / "MANIFEST.sha256").read_text().splitlines())
            files = {str(p.relative_to(packet)) for p in packet.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
            self.assertEqual({n.removeprefix("./") for n in rows}, files - {"MANIFEST.sha256"})
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (packet / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip()), {'RE-009-i3910-suffix-entry-or-insert': ['README.md', 'build.sh', 'count.rs', 'offline.log', 'placed.bin', 'rebuilt.bin', 'records.json', 'registry-proposal.json', 'table.rs', 'unwind.json', 'verify.py'], 'RE-009-i3910-small-data-items': ['README.md', 'compiled.bin', 'entries.json', 'harness/archive-joins/Cargo.lock', 'harness/archive-joins/Cargo.toml', 'harness/checkpoint-savep/Cargo.lock', 'harness/checkpoint-savep/Cargo.toml', 'harness/db-shard-guards/Cargo.lock', 'harness/db-shard-guards/Cargo.toml', 'harness/restore-mode-dispatch/Cargo.lock', 'harness/restore-mode-dispatch/Cargo.toml', 'harness/shard-router/Cargo.lock', 'harness/shard-router/Cargo.toml', 'harness/shard-router/lifetime/Cargo.toml', 'harness/shard-router/writer/Cargo.toml', 'offline.log', 'readers.log', 'readers.py', 'records.json', 'verify.py', 'wave4-correction.patch']}[packet.name])
            for name, digest in rows.items():
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_are_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        registry = byte_progress.load_registry(ROOT, "research/byte-windows.json")
        rows = [w for w in registry["windows"] if w["target"] == "node115" and w["start"] == 0x51EB190]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["end"], rows[0]["component"]), (0x51EB7E9, "storage"))
        self.assertEqual(rows[0]["source"]["body_sha256"], rows[0]["target_body_sha256"])
        data = json.loads((ROOT / "research/data-windows/storage-small-data-items.json").read_text())["data_windows"]
        self.assertEqual(sorted(w["address"] for w in data), [0x4659E5, 0x602780, 0x7D2284, 0x7D333F, 0x93BE3A])

    @unittest.skipUnless(NODE.exists(), "node #115 binary required")
    def test_packets_verify_with_controls(self):
        for packet in (ENTRY, DATA):
            run = subprocess.run([sys.executable, "-B", str(packet / "verify.py"), "--self-test"],
                                 capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(run.returncode, 0, run.stdout[-2000:] + run.stderr[-2000:])
            self.assertIn("control rejected", run.stdout)


if __name__ == "__main__":
    unittest.main()
