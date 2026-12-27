import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
TARGET = ROOT / "artifacts/node/115/hl-node"
PACKETS = {
    "RE-006-i3915-spot-order-amount": {0x57CC7E0: 851, 0x57CD2C0: 851},
    "RE-006-i3915-trigger-row-copy": {0x2427CF0: 672},
}


class OrderbookAmountAndRowCopies115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-spot-order-amount/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/exchange/Cargo.toml', 'harness/exchange/src/amount.rs', 'harness/exchange/src/lib.rs', 'harness/exchange/src/state.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/error.rs', 'harness/l1/src/l1_map.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot_meta.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-trigger-row-copy/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/src/orders.rs', 'offline.log', 'records.json', 'verify.py'])
        for name in PACKETS:
            for line in (WORK / name / "MANIFEST.sha256").read_text().splitlines():
                digest, rel = line.split(None, 1)
                self.assertEqual(hashlib.sha256((WORK / name / rel).read_bytes()).hexdigest(), digest, rel)

    def test_registered_windows(self) -> None:
        shards = json.loads((ROOT / "research/byte-windows.json").read_text())["shards"]
        for name, want in PACKETS.items():
            shard = f"research/byte-windows/{name.lower()}.json"
            self.assertIn(shard, shards)
            rows = json.loads((ROOT / shard).read_text())["windows"]
            self.assertEqual({r["start"]: r["end"] - r["start"] for r in rows}, want)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_replay_with_controls(self) -> None:
        for name in PACKETS:
            proc = subprocess.run([sys.executable, "-B", str(WORK / name / "verify.py"), "--controls"], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
