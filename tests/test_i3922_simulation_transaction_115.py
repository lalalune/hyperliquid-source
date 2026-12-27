"""Verify the #115 simulation clone packet and negative controls without compiling Rust."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


BASE = Path(__file__).resolve().parents[1]
ITEM = BASE / "research/work-items/RE-011-i3922-simulation-transaction"


class SimulationTransaction(unittest.TestCase):
    def test_contents(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-simulation-transaction/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'authorize.rs', 'bodies.bin', 'check.py', 'environment.rs', 'offline.log', 'records.json', 'retain.rs', 'transaction.rs'])
        for line in (ITEM / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ITEM / name).read_bytes()).hexdigest(), digest)
        records = json.loads((ITEM / "records.json").read_text())
        new_tx, new_env, auth, drop = records["records"]
        self.assertEqual([(r["start"], r["bytes"], r["raw_equal_bytes"], len(r["relocations"]))
                          for r in (new_tx, new_env, auth, drop)],
                         [(0x2a00be0, 1207, 1163, 11), (0x2a18f20, 433, 429, 1),
                          (0x22b1f80, 416, 392, 6), (0x29ed080, 128, 120, 2)])
        self.assertEqual(len(new_tx["compiled_frame"]["sites"]), 7)
        self.assertEqual([g["size"] for g in records["controls"]], [1348, 446])
        self.assertEqual([(g["size"], g["target_size"]) for g in records["gaps"]], [(472, 368)])
        shard = BASE / "research/byte-windows/evm-rpc-simulation-transaction.json"
        windows = json.loads(shard.read_bytes())["windows"]
        self.assertEqual([(w["start"], w["dependency"]) for w in windows],
                         [(0x2a00be0, "vendored-crates"), (0x2a18f20, "vendored-crates")])

    def test_target(self):
        if not Path("artifacts/node/115/hl-node").is_file():
            self.skipTest("requires the pinned #115 ELF")
        result = subprocess.check_output([sys.executable, "-B", ITEM / "check.py"], text=True)
        self.assertIn("verified 2 new dependency windows, 1640 bytes", result)


if __name__ == "__main__":
    unittest.main()
