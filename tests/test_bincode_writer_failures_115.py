"""Replay the #115 writer failures with and without the reconstructed node behavior."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
PACKET = WORK / "RE-005-i3907-writer-failure-contracts"
MANIFEST = ROOT / "src/bincode-fork/Cargo.toml"
TESTS = (
    "adversarial_wire_115", "array_encoder_emulation_115", "codec_boundaries",
    "deque_encoder_emulation_115", "deque_encoder_refusal_115",
    "greeting_encode_emulation_115", "greeting_writer_failures_115",
    "ordered_varint_emulation_115", "parent_writers", "request_writers",
    "scalar_encoder_emulation_115", "signed_deque",
)


class WriterFailures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT / "work").mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "work")
        cls.addClassCleanup(tmp.cleanup)
        cls.target = Path(tmp.name)
        cls.env = dict(os.environ, CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="false",
                       RUST_BACKTRACE="0")
        cls.env.pop("BINCODE_FORK_REFUSED_ROW", None)
        cls.flags = ["--locked", "--offline", "--release", "--target-dir", cls.target,
                     "--manifest-path", MANIFEST]

    def test_reference_rows(self):
        for name in ("scalar-encoder", "array-encoder", "ordered-varint", "deque-encoder"):
            with self.subTest(name=name):
                verify = WORK / f"RE-005-i3907-{name}-emulation/verify.py"
                subprocess.run([sys.executable, "-B", verify], cwd=ROOT, check=True)

    def test_complete_greeting_refusals(self):
        subprocess.run([sys.executable, "-B", PACKET / "greeting.py"], cwd=ROOT, check=True)

    def test_release_replays(self):
        targets = [arg for name in TESTS for arg in ("--test", name)]
        for mode in ([], ["--features", "node115-writers"]):
            with self.subTest(mode=mode):
                subprocess.run(["cargo", "+1.95.0", "test", *self.flags, *targets, *mode],
                               cwd=ROOT, env=self.env, check=True)

    def test_abort_consumer_and_negative_controls(self):
        # Cargo's test harness unwinds. Check the actual panic=abort release rlib too.
        subprocess.run(["cargo", "+1.95.0", "build", *self.flags, "--features", "node115-writers"],
                       cwd=ROOT, env=self.env, check=True)
        probe = self.target / "probe"
        lib = self.target / "release"
        subprocess.run([
            "rustc", "+1.95.0", "--edition=2024", "-Cpanic=abort", "-Copt-level=3",
            "-Coverflow-checks=no", "--cfg", 'feature="node115-writers"',
            "--extern", f"bincode_fork={lib}/libbincode_fork.rlib",
            "-L", f"dependency={lib}/deps", PACKET / "probe.rs", "-o", probe,
        ], cwd=ROOT, env=self.env, check=True)

        def run(*args):
            env = self.env | ({"BINCODE_FORK_REFUSED_ROW": "0"} if args else {})
            p = subprocess.run([probe, *args], cwd=ROOT, env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, -signal.SIGABRT, p.stderr)
            return p.stderr

        err = run()
        self.assertIn("spare=3 result=Ok(()) count=18446744073709551615", err)
        self.assertIn("attempt to add with overflow", err)
        self.assertNotIn("spare=2 result=", err)

        vectors = WORK / "RE-005-i3907-scalar-encoder-emulation/vectors.tsv"
        row = "vec_u64\t4294967296\t0\t0\t2\trefused\t8\t1\tfd\t8,16"
        self.assertIn(row, vectors.read_text(encoding='utf-8').splitlines())
        self.assertEqual(run(row).splitlines()[0], "memory allocation of 16 bytes failed")

        # These must reach our assertion that writing returned. Even a SIGABRT
        # here cannot pass as an allocation refusal with the right diagnostic.
        for index, wrong in ((6, "9"), (8, "fc"), (9, "9,16"), (9, "8,17")):
            with self.subTest(index=index, wrong=wrong):
                fields = row.split("\t")
                fields[index] = wrong
                err = run("\t".join(fields))
                self.assertIn("refused write returned Ok(())", err)
                self.assertNotIn("memory allocation of", err)


if __name__ == "__main__":
    unittest.main()
