"""Second (local, directly called) instance of the Action enum derived Clone in node 115: 0x51f5970."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-action-clone-local"
EXPECT = "1 windows 4942 bytes 4769 raw-equal 1 bodies"


class ActionCloneLocal(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-action-clone-local/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'clones.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/action_traits_crate/Cargo.lock', 'harness/action_traits_crate/Cargo.toml', 'harness/action_traits_crate/src/bytes.rs', 'harness/action_traits_crate/src/deploy.rs', 'harness/action_traits_crate/src/hex.rs', 'harness/action_traits_crate/src/lib.rs', 'harness/action_traits_crate/src/outcome.rs', 'harness/action_traits_crate/src/payloads.rs', 'harness/action_traits_crate/src/types.rs', 'harness/action_traits_crate/src/unvalidated.rs', 'harness/action_traits_crate/src/user.rs', 'harness/action_traits_crate/src/validator.rs', 'harness/action_traits_crate/src/vote_global.rs', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "clones.py"), "--verify"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(EXPECT, run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])

    @unittest.skipUnless(shutil.which("cargo") and (ROOT / "artifacts/node/115/hl-node").exists(),
                         "needs cargo +1.95.0 and the node 115 artifact")
    def test_rebuild(self):
        with tempfile.TemporaryDirectory(prefix="action-clone-local-") as tmp:
            env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=tmp, RUSTFLAGS="-C save-temps")
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                           cwd=PACKET / "harness", env=env, check=True, timeout=3000)
            run = subprocess.run([sys.executable, "-B", str(PACKET / "clones.py"), "--verify", "--rebuild",
                                  tmp + "/release/deps", "--build", "cgu2"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("rebuild cgu2 reproduces 1 windows", run.stdout)


if __name__ == "__main__":
    unittest.main()
