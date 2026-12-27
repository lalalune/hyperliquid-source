import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-funding-tracker-rmp-decoders"
TARGET = ROOT / "artifacts/node/115/hl-node"


class FundingTrackerRmpVisitSeqTests(unittest.TestCase):
    def test_manifest_and_records(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-funding-tracker-rmp-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'harness/vendor/allocator-api2-0.2.22/.cargo_vcs_info.json', 'harness/vendor/allocator-api2-0.2.22/.gitignore', 'harness/vendor/allocator-api2-0.2.22/CHANGELOG.md', 'harness/vendor/allocator-api2-0.2.22/Cargo.lock', 'harness/vendor/allocator-api2-0.2.22/Cargo.toml', 'harness/vendor/allocator-api2-0.2.22/Cargo.toml.orig', 'harness/vendor/allocator-api2-0.2.22/LICENSE-APACHE', 'harness/vendor/allocator-api2-0.2.22/LICENSE-MIT', 'harness/vendor/allocator-api2-0.2.22/README.md', 'harness/vendor/allocator-api2-0.2.22/src/lib.rs', 'harness/vendor/allocator-api2-0.2.22/src/nightly.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/alloc/global.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/alloc/mod.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/alloc/system.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/boxed.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/macros.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/mod.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/raw_vec.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/slice.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/unique.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/vec/drain.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/vec/into_iter.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/vec/mod.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/vec/partial_eq.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/vec/set_len_on_drop.rs', 'harness/vendor/allocator-api2-0.2.22/src/stable/vec/splice.rs', 'offline.log', 'rebuild.py', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=3, bytes=9861, relocations=198))
        self.assertEqual([r["start"] for r in rec["records"]], [0x1807140, 0x2F8B9D0, 0x47DE710])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK:", out)


if __name__ == "__main__":
    unittest.main()
