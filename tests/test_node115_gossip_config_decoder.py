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



class Node115GossipConfigDecoderExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-012-node115-gossip-config-decoder', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.require(1, _S('msg'))
        with self.assertRaisesRegex(ValueError, 'must be exact bytes'):
            tool.digest(_B(b'abcd'))
        with self.assertRaisesRegex(ValueError, 'must be an exact Path'):
            tool.package_report(_S('/nonexistent'))
        self.assertIsNone(tool.require(True, 'msg'))
        self.assertEqual(tool.digest(b'abcd'), tool.digest(b'abcd'))



if __name__ == "__main__":
    unittest.main()
