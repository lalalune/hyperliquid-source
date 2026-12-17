"""Replay node #115 one-word and four-word reader rows, and show that wrong sources fail them."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-u64-reader-emulation"
MAINTAINED = ROOT / "src/node115-u64-reader-state/lib.rs"
READER = ROOT / "src/node115-gossip-rpc-request/reader"
IMPORTED = "research/imported/node115-reader-45e91f8499f1a78460407d235f580c1625f44d1a/lib.rs"

WRONG = [
    ("marker < 251", "marker < 250"),
    ("input.len() <= 8", "input.len() <= 7"),
    ("if slow { 3 } else { 2 }", "2"),
    ("self.charge(8)?", "self.charge(4)?"),
    ("self.charge(32)?", "self.charge(24)?"),
    ("from_le_bytes", "from_be_bytes"),
    # Roll the charge back when it exceeds the limit.
    ("            self.charged = next;\n            if next > limit {\n                return Err(Error::Limit);\n"
     "            }\n",
     "            if next > limit {\n                return Err(Error::Limit);\n            }\n"
     "            self.charged = next;\n"),
    # Keep the marker when a short input is refused.
    ("            self.remaining = &input[1..];\n        }\n        if marker", "        }\n        if marker"),
]


def cargo_test(manifest, target):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "target_emulation",
         "--manifest-path", str(manifest)],
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)), capture_output=True, text=True)


class U64ReaderEmulation(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_imported_source_is_the_maintained_reader(self):
        # The maintained crate now appends the #115 u64 + 32-byte prefix
        # decoder. The entire preceding reader must still match the import.
        reader, marker, extension = MAINTAINED.read_bytes().partition(
            b"\n/// Decode the prefix observed at #115 0x5821720"
        )
        self.assertTrue(marker)
        self.assertEqual(reader, (ROOT / IMPORTED).read_bytes())
        self.assertIn(b"pub fn decode_u64_bytes32(", extension)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_source_matches_and_wrong_sources_fail(self):
        source = (ROOT / IMPORTED).read_text()
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            run = cargo_test(READER / "Cargo.toml", scratch / "target")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            # Run the same binary-derived rows against the full maintained
            # source, using a separate adapter and empty target directory.
            live = scratch / "maintained"
            crate = live / READER.relative_to(ROOT)
            shutil.copytree(READER, crate)
            (live / IMPORTED).parent.mkdir(parents=True)
            shutil.copyfile(MAINTAINED, live / IMPORTED)
            run = cargo_test(crate / "Cargo.toml", live / "target")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for index, (old, new) in enumerate(WRONG):
                with self.subTest(old=old, new=new):
                    copy = scratch / str(index)
                    crate = copy / READER.relative_to(ROOT)
                    shutil.copytree(READER, crate)
                    (copy / IMPORTED).parent.mkdir(parents=True)
                    self.assertEqual(source.count(old), 1)
                    (copy / IMPORTED).write_text(source.replace(old, new))
                    # Cargo would reuse the correct build from a shared directory: the source is outside the package.
                    run = cargo_test(crate / "Cargo.toml", copy / "target")
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test result: FAILED. 0 passed; 1 failed", run.stdout, run.stderr)


if __name__ == "__main__":
    unittest.main()
