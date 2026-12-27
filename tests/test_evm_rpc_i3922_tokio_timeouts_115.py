import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3922-evm-rpc-tokio-timeouts"
TARGET = ROOT / "artifacts/node/115/hl-node"


class TokioTimeouts115Test(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'records.json', 'objects.bin', 'objects.json', 'verify.py', 'extract.py', 'link.py', 'target.py', 'build.sh', 'Cargo.toml', 'Cargo.lock', 'src/main.rs', 'addresses.txt'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verifier_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / "offline.log").read_text())
        self.assertIn("functions 2 of 2 bytes 865", run.stdout)
        self.assertNotIn("wrong", run.stdout)

    def test_windows_are_the_records(self):
        records = json.loads((PKT / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/evm-rpc-tokio-timeouts.json").read_text())
        self.assertEqual(len(shard["windows"]), 2)
        pkt_ev = (PKT / "records.json").relative_to(ROOT).as_posix()
        for w in shard["windows"]:
            orig = w
            while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["evidence"], pkt_ev)
            r = records[orig["relocations"]["pointer"][1]]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (r["start"], r["end"], r["target_body_sha256"]))
            self.assertEqual(w["dependency"], "vendored-crates")


if __name__ == "__main__":
    unittest.main()
