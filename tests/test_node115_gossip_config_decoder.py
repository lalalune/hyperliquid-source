"""Exercise the #115 config loader from the captured ELF and the two Rust entry points."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-gossip-config-decoder"


class GossipConfigDecoderTests(unittest.TestCase):
    def test_native_file_dispatch_and_vendored_sources(self):
        subprocess.run([sys.executable, "-B", PACKET / "verify.py"], cwd=ROOT, check=True)

    def test_offline_decoding_and_cli_admission(self):
        with tempfile.TemporaryDirectory() as work:
            env = dict(os.environ, CARGO_HOME=str(Path(work) / "cargo"),
                       CARGO_TARGET_DIR=str(Path(work) / "target"))
            for crate, test in [("node-runtime", "gossip_config_decode"), ("hl-node", "gossip_override")]:
                with self.subTest(crate=crate):
                    subprocess.run(
                        ["cargo", "+1.95.0", "test", "--locked", "--offline", "--manifest-path",
                         ROOT / "src" / crate / "Cargo.toml", "--test", test], cwd=ROOT, env=env, check=True,
                    )


if __name__ == "__main__":
    unittest.main()
