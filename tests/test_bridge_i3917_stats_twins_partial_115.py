"""RE-001 i3917 bridge2.rs:477 stats twins: partial packet integrity and static checks."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-stats-twins-partial"
BINARY = ROOT / "artifacts/node/115/hl-node"


class TestBridgeI3917StatsTwinsPartial115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge-stats-twins-partial/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'probe.py', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/probe.rs', 'twins.json', 'verify.py'])
        seen = set()
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
            seen.add(rel)
        self.assertTrue({"README.md", "verify.py", "probe.py", "twins.json", "offline.log",
                         "probe/Cargo.toml", "probe/Cargo.lock", "probe/probe.rs"} <= seen)

    def test_recorded_facts(self):
        data = json.loads((PACKET / "twins.json").read_text())
        self.assertEqual(data["fde_sizes"], [2509, 2509])
        twin = data["twin"]
        self.assertEqual(twin["instructions"], 518)
        self.assertEqual(twin["differing_bytes"], 60)
        self.assertEqual(twin["unexplained"], [])
        self.assertEqual(len(twin["ctx_field_offsets"]), 5)
        self.assertEqual(data["locations"]["caller"]["file"], "l1/src/bridge2.rs")
        self.assertEqual(data["locations"]["indexmap_get_mut"]["line"], 820)
        self.assertEqual(data["hash_fn"]["calls"], 1)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("matched insns (LCS) 354", log)
        self.assertIn("partial", (PACKET / "README.md").read_text())

    @unittest.skipUnless(BINARY.is_file(), "node #115 artifact not present")
    def test_verify_against_binary(self):
        subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], check=True,
                       capture_output=True)


if __name__ == "__main__":
    unittest.main()
