import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i3929-p01-axum-url-params-next"
TARGET = ROOT / "artifacts/node/115/hl-node"


class P01AxumUrlParamsNext115Test(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'addresses.txt', 'build.sh', 'Cargo.lock', 'Cargo.toml', 'extract.py', 'link.py', 'objects.bin', 'objects.json', 'offline.log', 'README.md', 'records.json', 'src/main.rs', 'target.py', 'verify.py'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verifier_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        log_lines = (PKT / "offline.log").read_text().splitlines()
        out_lines = run.stdout.splitlines()
        self.assertTrue(out_lines)
        self.assertTrue(any(log_lines[i:i + len(out_lines)] == out_lines for i in range(len(log_lines) - len(out_lines) + 1)))
        self.assertIn("functions 1 of 1 bytes 672", run.stdout)
        self.assertNotIn("wrong", run.stdout)

    def test_windows_are_the_records(self):
        records = json.loads((PKT / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p01-axum-url-params-next.json").read_text())
        self.assertEqual(len(shard["windows"]), 1)
        for w in shard["windows"]:
            r = records[w["relocations"]["pointer"][1]]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (r["start"], r["end"], r["target_body_sha256"]))
            self.assertEqual(w["dependency"], "vendored-crates")
            self.assertIn(w["dependency_identity"], ("vendored-crates:axum",))
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["source"]["offset"], r["source_offset"])


if __name__ == "__main__":
    unittest.main()
