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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-dec25-log-state-cguard/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['research/byte-windows/fp-foundation-3906-dec25-log-state-payload.json', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/README.md', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/bodies.bin', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/harness/crit.rs', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/harness/jem_shim.rs', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/harness/main.rs', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/records.json', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/verify.py', 'src/node115-base/src/guards.rs', 'src/node115-base/tests/c_guard.rs', 'src/node115-base/tests/integration.rs', 'tests/test_foundation_i3906_dec25_log_state_cguard_115.py'])
        rows = (PACKET / "MANIFEST.sha256").read_bytes().decode().splitlines()
        self.assertTrue(rows)
        for line in rows:
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), digest, rel)
        pinned = {line.split(None, 1)[1] for line in rows}
        self.assertIn("src/node115-base/src/guards.rs", pinned)
        self.assertIn("src/node115-base/tests/c_guard.rs", pinned)

    def test_body_is_registered_once(self):
        # The rebuild is equal outside relocations; exactly one window, in this packet's shard, claims it.
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        windows = list(registry.get("windows", []))
        for shard in registry.get("shards", []):
            path = shard if isinstance(shard, str) else shard.get("path")
            windows += json.loads((ROOT / path).read_text()).get("windows", [])
        hits = [w for w in windows
                if isinstance(w.get("start"), int) and w["start"] < BODY[1] and BODY[0] < w.get("end", 0)]
        self.assertEqual([(w["id"], w["start"], w["end"]) for w in hits],
                         [("node115-foundation-3906-dec25-1544b00", BODY[0], BODY[1])])
        rel = "research/work-items/RE-001-i3906-dec25-log-state-cguard/"
        for name in ("bodies.bin", "records.json"):
            self.assertEqual(registry["evidence_sha256"][rel + name],
                             hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), name)
        rec = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.assertEqual((rec["start"], rec["end"], rec["bytes"]), (BODY[0], BODY[1], 2184))
        self.assertEqual(rec["non_relocation_bytes"], 1952)
        self.assertEqual(len(rec["relocations"]), 58)

    def test_reconstruction_keeps_the_target_order(self):
        src = (ROOT / "src/node115-base/src/guards.rs").read_text()
        body = src[src.index("pub fn set(&mut self, val: T)"):]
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
        self.assertIn("RECORD SELF-TEST OK: 9/9 body corruptions rejected", out)


if __name__ == "__main__":
    unittest.main()
