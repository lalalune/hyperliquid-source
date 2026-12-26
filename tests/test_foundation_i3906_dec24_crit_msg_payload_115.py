import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-dec24-crit-msg-payload"
SHARD = ROOT / "research/byte-windows/fp-foundation-3906-dec24-crit-msg-payload.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXTENTS = [(0x15444D0, 0x154498B)]


class CritMsgPayloadTests(unittest.TestCase):
    def test_manifest_and_windows(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'harness/chain.rs', 'harness/crit.rs', 'harness/jem_shim.rs', 'harness/main.rs', 'offline.log', 'records.json', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=1211, relocations=33))
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], EXTENTS)
        for window, record in zip(windows, rec["records"]):
            self.assertEqual((window.get("prior_candidate") or window)["source"]["body_sha256"], record["source_body_sha256"])
            self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)


if __name__ == "__main__":
    unittest.main()
