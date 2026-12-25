import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-dec25-log-state-cguard"
TARGET = ROOT / "artifacts/node/115/hl-node"
BODY = (0x1544B00, 0x1545388)


class LogStateCGuardTests(unittest.TestCase):
    def test_manifest(self):
        rows = (PACKET / "MANIFEST.sha256").read_bytes().decode().splitlines()
        self.assertTrue(rows)
        for line in rows:
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), digest, rel)
        pinned = {line.split(None, 1)[1] for line in rows}
        self.assertIn("src/node115-base/src/guards.rs", pinned)
        self.assertIn("src/node115-base/tests/c_guard.rs", pinned)

    def test_body_is_not_registered(self):
        # The rebuild is a near match only; no window may claim the body.
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        windows = list(registry.get("windows", []))
        for shard in registry.get("shards", []):
            path = shard if isinstance(shard, str) else shard.get("path")
            windows += json.loads((ROOT / path).read_text()).get("windows", [])
        hits = [w.get("id") for w in windows
                if isinstance(w.get("start"), int) and w["start"] < BODY[1] and BODY[0] < w.get("end", 0)]
        self.assertEqual(hits, [])

    def test_reconstruction_keeps_the_target_order(self):
        src = (ROOT / "src/node115-base/src/guards.rs").read_text()
        body = src[src.index("pub fn set(&mut self, val: Option<T>)"):]
        order = ["if val == self.val", "assert!(!self.frozen", "if self.n_set != 0", "assert_eq!(val, self.val",
                 "self.val = val", "self.n_set += 1", "CGuard was set too many times"]
        positions = [body.index(x) for x in order]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("OnceLock", src)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK: 42 instructions, 8 slots, 2 literals, 5 locations, 19 call sites", out)
        self.assertIn("SELF-TEST OK: 59/59 corruptions rejected", out)


if __name__ == "__main__":
    unittest.main()
