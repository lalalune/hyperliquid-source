"""RE-006: node 115 order lookup, cancel and peer-cancel byte matches."""
import hashlib
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-p03-lifecycle"
spec = importlib.util.spec_from_file_location("re006_p03_lifecycle", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class OrderLifecycle(unittest.TestCase):
    def test_windows_and_bindings(self):
        s = census.verify(quiet=True)
        self.assertEqual(s["windows"], len(json.loads((PACKET / "functions.json").read_text())))

    def test_rebuild(self):
        r = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True) if shutil.which("rustc") else None
        if r is None or r.stdout.strip() != census.TOOLCHAIN:
            self.skipTest("rustc 1.95.0 not installed")
        census.verify(rebuild=True, quiet=True)

    def test_negative_controls(self):
        census.negative()

    def test_registered(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-orderbook-p03.json").read_text())["windows"]
        doc = json.loads((PACKET / "windows.json").read_text())["windows"]
        mine = [w for w in shard if w["id"].startswith(census.PREFIX)]
        self.assertEqual(len(mine), len(doc))
        for w, want in zip(mine, doc):
            orig = w
            while isinstance(orig, dict) and orig != want and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual((w["id"], w["start"], w["end"], w["target_body_sha256"]),
                             (want["id"], want["start"], want["end"], want["target_body_sha256"]))
            self.assertEqual(orig, want)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bindings.json', 'bodies.bin', 'book.rs', 'census.py', 'functions.json', 'offline.log', 'register.py', 'windows.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
