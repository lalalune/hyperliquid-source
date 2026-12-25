"""Tests for RE-002 #11364 elf-layout-data w15: _Unwind_Resume LSDA rule, LastInSection padding, LSDA pointers."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w15-cfi-lsda"
SHARDS = ("research/data-windows/elf-layout-data-w15-eh-frame.json",
          "research/data-windows/elf-layout-data-w15-eh-frame-hdr.json")
NODE = ROOT / "artifacts/node/115/hl-node"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRules(unittest.TestCase):
    """The new rules on hand-written code (no node bytes)."""

    def setUp(self):
        self.cfi = load("w15_cfi_test", PACKET / "cfi.py")

    def test_unwind_resume_call_predicts_lsda(self):
        # push rax; call noreturn; mov rdi,rax; call _Unwind_Resume (at 0x1201)
        code = bytes.fromhex("50" "e8fb000000" "4889c7" "e8f3010000")
        prog, lsda = self.cfi.synth(code, 0x1000, lambda va, n: None)
        self.assertFalse(lsda)
        prog2, lsda2 = self.cfi.synth(code, 0x1000, lambda va, n: None, resume=0x1201)
        self.assertTrue(lsda2)
        self.assertEqual(prog, prog2)
        self.assertFalse(self.cfi.synth(code, 0x1000, lambda va, n: None, resume=0x1211)[1])


class TestPacket(unittest.TestCase):
    def test_manifest_sha256(self):
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_shards_and_pins(self):
        summary = json.loads((PACKET / "summary.json").read_text())
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        total = 0
        for shard in SHARDS:
            self.assertIn(shard, reg["shards"])
            total += sum(w["size"] for w in json.loads((ROOT / shard).read_text())["data_windows"])
        self.assertEqual(total, summary["bytes"])
        for name in ("records.tsv", "eh_frame.bin", "hdr.bin"):
            rel = f"research/work-items/{PACKET.name}/{name}"
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            res = subprocess.run([sys.executable, "-O", "-B", str(PACKET / "register.py"), flag],
                                 cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{flag} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
