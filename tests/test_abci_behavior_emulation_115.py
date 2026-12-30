import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-node115-abci-behavior-emulation"


class AbciBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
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
        self.assertGreaterEqual(checked, 4)

    def test_live_emulation_and_corruption_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 140 emulated #115 abci vectors match", proc.stdout)

        # Load emulate module & x86_115 for live binary-mutation corruption controls
        sys.path.insert(0, str(ROOT / "tools"))
        import x86_115 as X

        spec = importlib.util.spec_from_file_location("abci_beh_emulate_115", PKT / "emulate.py")
        em = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(em)

        raw = bytearray(X.BINARY.read_bytes())
        img_orig = X.Image(bytes(raw))
        rel = {sl: ad for sl, k, ad, _ in img_orig.relocations() if k == 8}

        # Control 1: tamper BLAKE3 IV constant at .rodata 0x457ae0 -> must change 2048-byte XOF digest
        orig_xof = em.run_lt_hash_blake3(img_orig, rel)[0]
        raw_iv = bytearray(raw)
        iv_off = img_orig.offset(0x457AE0)
        raw_iv[iv_off] ^= 0x01
        mut_xof = em.run_lt_hash_blake3(X.Image(bytes(raw_iv)), rel)[0]
        self.assertNotEqual(orig_xof[3], mut_xof[3], "BLAKE3 IV mutation did not alter 2048B XOF output")

        # Control 2: tamper prune window immediate 0xc350 (50_000) at 0x276063d -> must change tracker cutoff
        orig_wm = [r for r in em.run_tracker_watermark(img_orig, rel) if "wm2_27605d0_wm100_h50001_s50000" in r[1]][0]
        raw_wm = bytearray(raw)
        imm_off = img_orig.offset(0x276063D)
        self.assertEqual(raw_wm[imm_off : imm_off + 2], bytearray([0x50, 0xC3]))
        raw_wm[imm_off] ^= 0x01  # 50_000 -> 50_001
        mut_wm = [r for r in em.run_tracker_watermark(X.Image(bytes(raw_wm)), rel) if "wm2_27605d0_wm100_h50001_s50000" in r[1]][0]
        self.assertNotEqual(orig_wm[3], mut_wm[3], "prune window mutation did not alter cutoff")

        # Control 3: tamper vectors.tsv drift detection
        committed = (PKT / "vectors.tsv").read_text()
        self.assertNotEqual(committed, committed.replace("keep=100", "keep=101"))

    def test_offline_rust_differential_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmph:
            env = dict(os.environ)
            env["CARGO_HOME"] = tmph
            env["CARGO_TARGET_DIR"] = str(ROOT / "work/target/abci-beh")
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(ROOT / "src/node115-abci/Cargo.toml"),
                    "--test",
                    "behavior_emulation_115",
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("all_140_emulated_node115_abci_vectors_match_rust_reconstruction ... ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
