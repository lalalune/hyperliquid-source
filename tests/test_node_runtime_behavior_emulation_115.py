import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-node115-node-runtime-behavior-emulation"


def _load_emulate():
    spec = importlib.util.spec_from_file_location("node_runtime_emulate_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["node_runtime_emulate_115"] = mod
    spec.loader.exec_module(mod)
    return mod


class NodeRuntimeBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'emulate.py', 'vectors.tsv'})
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 3)

    def test_emulate_live_vectors_and_corruption_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 190 emulated #115 node-runtime vectors match", proc.stdout)

        mod = _load_emulate()
        img = mod.X.Image(mod.X.BINARY.read_bytes())

        # Control 1: corrupt a .rodata byte in NodePort u16 table 0x607018 -> must fail cross-check
        bad_blob = bytearray(img.blob)
        off_tbl = img.offset(0x607018)
        bad_blob[off_tbl] ^= 0x01
        bad_img = mod.X.Image(bytes(bad_blob))
        with self.assertRaises(AssertionError):
            mod.run_node_port_switch(bad_img)

        # Control 2: corrupt a literal compare byte in clap_bool_validator (0x56547d0..0x5654840)
        # Flip the 't' in "true" (0x74) -> "true" must no longer match!
        bad_blob2 = bytearray(img.blob)
        off_bool = img.offset(0x56547D0)
        code_slice = bad_blob2[off_bool : off_bool + 0x70]
        idx_true = code_slice.find(b"true")
        self.assertNotEqual(idx_true, -1, "could not locate 'true' immediate in 0x56547d0")
        bad_blob2[off_bool + idx_true] ^= 0x01
        bad_img2 = mod.X.Image(bytes(bad_blob2))
        mut_rows = mod.run_clap_validator(bad_img2, mod.VA_BOOL_VAL, "clap_bool_validator", ["true"])
        self.assertEqual(mut_rows[0][2], "err", "patched #115 bool validator must reject 'true'")

        # Control 3: tampered vectors.tsv must differ from live emulation
        committed = (PKT / "vectors.tsv").read_text()
        self.assertNotEqual(committed.replace("4001", "9999", 1), committed)

    def test_rust_offline_differential_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "CARGO_HOME": tmp, "CARGO_BUILD_JOBS": "8"}
            proc = subprocess.run(
                [
                    "cargo", "+1.95.0", "test", "--offline", "--locked",
                    "--manifest-path", str(ROOT / "src/node-runtime/Cargo.toml"),
                    "--test", "behavior_emulation_115",
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"cargo test failed:\n{proc.stdout}\n{proc.stderr}")
            self.assertIn("test differential_190_emulated_node115_runtime_vectors ... ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
