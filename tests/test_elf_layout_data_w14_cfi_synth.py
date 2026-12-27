"""Tests for RE-002 #11364 elf-layout-data w14: FDEs rebuilt from registered .text windows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w14-cfi-synth"
SHARDS = ("research/data-windows/elf-layout-data-w14-eh-frame.json",
          "research/data-windows/elf-layout-data-w14-eh-frame-hdr.json")
NODE = ROOT / "artifacts/node/115/hl-node"


def load_cfi():
    spec = importlib.util.spec_from_file_location("w14_cfi", PACKET / "cfi.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCfiModel(unittest.TestCase):
    """The model on hand-written functions (no node bytes)."""

    def setUp(self):
        self.cfi = load_cfi()

    def synth(self, hexcode):
        return self.cfi.synth(bytes.fromhex(hexcode), 0x1000, lambda va, n: None)

    def test_leaf(self):
        self.assertEqual(self.synth("31c0c3"), (b"", False))  # xor eax,eax; ret

    def test_push_sub_epilogue(self):
        # push rbx; sub rsp,0x10; call; add rsp,0x10; pop rbx; ret
        prog, lsda = self.synth("534883ec10e8000000004883c4105bc3")
        self.assertFalse(lsda)
        self.assertEqual(prog.hex(), "410e10" "440e20" "8302" "490e10" "410e08")

    def test_epilogue_then_more_code(self):
        # push rbx; test edi,edi; je +2; pop rbx; ret; xor eax,eax; pop rbx; ret
        prog, _ = self.synth("5385ff74025bc331c05bc3")
        # after the first ret the full frame is restored at the next block
        self.assertEqual(prog.hex(), "410e10" "8302" "450e08" "410e10" "430e08")

    def test_refuses_body_stack_adjust(self):
        with self.assertRaises(self.cfi.Fail):
            self.synth("534883ec10" "31c0" "4883ec08" "5bc3")  # a second sub rsp after body code


class TestPacket(unittest.TestCase):
    def test_manifest_sha256(self):
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip('*') for ln in lines if ln.strip()}, {'cfi.py', 'eh_frame.bin', 'hdr.bin', 'offline.log', 'README.md', 'records.tsv', 'register.py', 'summary.json'})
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
