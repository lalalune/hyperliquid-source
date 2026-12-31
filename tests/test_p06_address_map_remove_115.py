"""Recheck the p06 L1Map address removal window (0x3bf12b0) against the captured bytes, with controls."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-p06-address-map-remove"
EXPECTED_MANIFEST_ENTRIES = ("Cargo.lock", "Cargo.toml", "README.md", "bodies.bin", "build.sh", "offline.log", "packet.json", "records.json", "src/l1_map.rs", "src/lib.rs", "src/tags.rs", "tools/cmpsym.py", "tools/packet.py", "tools/relmatch.py", "tools/relnode.py", "tools/relobj.py", "tools/xrefs.py")


class P06AddressMapRemove(unittest.TestCase):
    def test_check(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "tools/packet.py"), str(PACKET), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("check: 1 functions, 1165 bytes, 1128 raw-equal", r.stdout)
        self.assertIn(", 0 differences outside 10 relocation fields", r.stdout)

    def test_manifest(self):
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES))
        r = subprocess.run(["sha256sum", "-c", "--quiet", "MANIFEST.sha256"], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
