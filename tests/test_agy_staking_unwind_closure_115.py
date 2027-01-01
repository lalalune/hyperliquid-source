"""Unit tests and fail-closed controls for RE-002 #11364 / RE-008 #3928 staking unwind closure."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-agy-staking-closure"
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyStakingUnwindClosure115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_packet(self):
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = [line.strip().split("  ", 1) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 4)
        for want, name in rows:
            got = hashlib.sha256((PKT / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")
        files = {p.relative_to(PKT).as_posix() for p in sorted(PKT.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_sweep_and_controls_pure_stdlib(self):
        mod = _load("agy_staking_unwind_closure_verify", PKT / "verify.py")
        mod.verify(self_test=True)


if __name__ == "__main__":
    unittest.main()
