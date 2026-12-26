"""RE-002-i3925-rmp-write-sint-4e386d0: compiled match of rmp write_sint 0x4e386d0 against node 115."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-002-i3925-rmp-write-sint-4e386d0"
BINARY = ROOT / "artifacts/node/115/hl-node"


def verify(packet):
    return subprocess.run([sys.executable, "-B", str(PACKET / "packet.py"), "--packet", str(packet), "--verify"],
                          cwd=ROOT, capture_output=True, text=True)


class RmpWriteSint(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/users/Cargo.toml', 'harness/users/src/lib.rs', 'offline.log', 'packet.py', 'plan.json', 'rebuild.sh'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    def test_saved_window_matches_outside_relocations(self):
        p = verify(PACKET)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 1 windows 2193 bytes 2124 raw-equal; 2101 one-bit changes rejected", p.stdout)

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    def test_corrupted_body_is_rejected(self):
        # One changed instruction byte, with the stored digest adapted: only the comparison can notice it.
        with tempfile.TemporaryDirectory() as d:
            for name in ("plan.json", "census.json", "bodies.bin"):
                shutil.copy(PACKET / name, d)
            body = bytearray((PACKET / "bodies.bin").read_bytes())
            fields = {r["offset"] + k for r in json.loads((PACKET / "census.json").read_text())["windows"][0]["relocations"]
                      for k in range(4)}
            at = next(i for i in range(len(body) // 2, len(body)) if i not in fields)
            body[at] ^= 1
            Path(d, "bodies.bin").write_bytes(body)
            doc = json.loads(Path(d, "census.json").read_text())
            doc["windows"][0]["body_sha256"] = hashlib.sha256(body).hexdigest()
            Path(d, "census.json").write_text(json.dumps(doc))
            p = verify(d)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("AssertionError", p.stderr)

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/five-vaults-1225.json").read_text())
        mine = [w for w in shard["windows"] if w["evidence"] == PACKET.relative_to(ROOT).as_posix() + "/census.json"]
        self.assertEqual([(w["id"], w["start"], w["end"], w["component"]) for w in mine],
                         [("node115-vendored-rmp-write-sint-4e386d0", 0x4E386D0, 0x4E38F61, "foundation")])
        self.assertNotIn("comparison_mode", mine[0])

    def test_log_records_the_rebuild(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 1 windows 2193 bytes 2124 raw-equal; 2101 one-bit changes rejected", log)
        self.assertIn("rebuild gives the same 1 bodies", log)


if __name__ == "__main__":
    unittest.main()
