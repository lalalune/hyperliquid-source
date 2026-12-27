"""RE-007-node115-dex-position-close-orders: saved bodies and registration against node #115."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-007-node115-dex-position-close-orders"


def check(packet):
    return subprocess.run([sys.executable, "-B", str(packet / "verify.py"), "--check"], cwd=ROOT, capture_output=True, text=True)


class DexPositionCloseOrders(unittest.TestCase):
    def test_saved_bodies_match(self):
        p = check(PACKET)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("2 saved bodies equal outside their relocation fields", p.stdout)

    def test_changed_body_is_refused(self):
        with tempfile.TemporaryDirectory(dir=PACKET.parent) as d:
            for name in ("verify.py", "census.json", "bodies.bin"):
                (Path(d) / name).write_bytes((PACKET / name).read_bytes())
            body = bytearray((PACKET / "bodies.bin").read_bytes())
            body[0] ^= 1
            (Path(d) / "bodies.bin").write_bytes(body)
            self.assertNotEqual(check(Path(d)).returncode, 0)

    def test_registered_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/seven-dex-registry-01-1226.json").read_text())
        rows = {w["start"]: w for w in shard["windows"]}
        for r in json.loads((PACKET / "census.json").read_text())["records"]:
            w = rows[r["start"]]
            self.assertEqual((w["end"], w["target_body_sha256"]), (r["end"], r["target_body_sha256"]))


if __name__ == "__main__":
    unittest.main()
