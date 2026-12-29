"""RE-001-i3925-vaults-share-split-match: compiled match of the share withdrawal settlement 0x44af2f0 against node 115."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-share-split-match"
BINARY = ROOT / "artifacts/node/115/hl-node"


def verify(packet):
    return subprocess.run([sys.executable, "-B", str(PACKET / "packet.py"), "--packet", str(packet), "--verify"],
                          cwd=ROOT, capture_output=True, text=True)


class ShareSplitMatch(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-share-split-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/amounts.rs', 'harness/base/src/err.rs', 'harness/base/src/l1_map.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/split/Cargo.toml', 'harness/split/src/lib.rs', 'harness/step/Cargo.toml', 'harness/step/src/lib.rs', 'offline.log', 'packet.py', 'plan.json', 'rebuild.sh'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    def test_saved_window_matches_outside_relocations(self):
        p = verify(PACKET)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 1 windows 4550 bytes 4176 raw-equal; 4170 one-bit changes rejected", p.stdout)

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
        mine = [w for w in shard["windows"] if (w.get("prior_candidate") or w)["evidence"] == PACKET.relative_to(ROOT).as_posix() + "/census.json"]
        self.assertEqual([(w["id"], w["start"], w["end"], w["component"]) for w in mine],
                         [("node115-i3925-vaults-44af2f0", 0x44AF2F0, 0x44B04B6, "vaults")])
        self.assertNotIn("comparison_mode", mine[0])

    def test_log_records_the_rebuild(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 1 windows 4550 bytes 4176 raw-equal; 4170 one-bit changes rejected", log)
        self.assertIn("rebuild gives the same 1 bodies", log)


if __name__ == "__main__":
    unittest.main()
