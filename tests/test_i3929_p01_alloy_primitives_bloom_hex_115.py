import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i3929-p01-alloy-primitives-bloom-hex"
TARGET = ROOT / "artifacts/node/115/hl-node"


class P01AlloyPrimitivesBloomHex115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-p01-alloy-primitives-bloom-hex/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'addresses.txt', 'build.sh', 'extract.py', 'link.py', 'objects.bin', 'objects.json', 'offline.log', 'records.json', 'src/lib.rs', 'src/main.rs', 'target.py', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verifier_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / "offline.log").read_text())
        self.assertIn("functions 7 of 7 bytes 2801", run.stdout)
        self.assertNotIn("wrong", run.stdout)

    def test_windows_are_the_records(self):
        records = json.loads((PKT / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p01-alloy-primitives-bloom-hex.json").read_text())
        self.assertEqual(len(shard["windows"]), 7)
        superseded = []
        for w in shard["windows"]:
            if PKT.name not in w["evidence"]:
                # A later packet placed this body. It must equal #115 byte for byte,
                # and the comparison made here must be kept as its prior candidate.
                self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
                w = w["prior_candidate"]
                superseded.append(w["start"])
            r = records[w["relocations"]["pointer"][1]]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (r["start"], r["end"], r["target_body_sha256"]))
            self.assertEqual(w["dependency"], "vendored-crates")
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["source"]["offset"], r["source_offset"])
        self.assertIn(superseded, ([], [0x144F630]))


if __name__ == "__main__":
    unittest.main()
