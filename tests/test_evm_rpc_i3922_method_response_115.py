"""Offline receipt checks for the two #115 EVM RPC MethodResponse monomorphizations."""
import hashlib
import json
import runpy
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-method-response"
SHARD = "research/byte-windows/evm-rpc-method-response.json"


class MethodResponse115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'compiles.log', 'fees.patch', 'hash.patch', 'offline.log', 'rebuild-difference.log', 'records.json', 'replay.py', 'response_build.py'])
        pins = dict(line.split(None, 1)[::-1] for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertTrue({"records.json", "bodies.bin", "hash.patch", "fees.patch", "response_build.py",
                         "replay.py", "offline.log", "README.md"} <= pins.keys())
        for name, expected in pins.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_dependency_registration(self):
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn(SHARD, registry["shards"])
        for name in ("records.json", "bodies.bin"):
            path = PACKET / name
            self.assertEqual(registry["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())
        windows = json.loads((ROOT / SHARD).read_bytes())["windows"]
        self.assertEqual([(r["start"], r["end"]) for r in windows],
                         [(0x22D7A70, 0x22D84D4)])
        for r in windows:
            self.assertEqual((r["component"], r["dependency"]), ("evm-rpc", "vendored-crates"))

    def test_cross_build_symbol_scope(self):
        with patch.object(sys, "path", list(sys.path)):
            comparable = runpy.run_path(str(PACKET / "replay.py"))["comparable"]

        def proof(*symbols):
            return {"records": [{"symbols": list(symbols), "bindings": dict.fromkeys(symbols, 1)}]}

        plain = comparable(proof("drop.llvm.123"))
        self.assertEqual(plain, comparable(proof("drop.llvm.456")))
        self.assertNotEqual(plain, comparable(proof("other.llvm.123")))
        self.assertNotEqual(plain, comparable(proof("drop.llvm.123.other")))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            comparable(proof("drop.llvm.123", "drop.llvm.456"))

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "#115 artifact unavailable")
    def test_replay(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "replay.py"), "--self-test"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        for expected in ("2217/2217 outside 71 relocations", "2364/2364 outside 74 relocations",
                         "1/6 same-size FDEs", "1/2 same-size FDEs", "LSDA 176 B equal",
                         "LSDA 164 B equal", "Rejected opcode", "PASS node #115"):
            self.assertIn(expected, run.stdout)


if __name__ == "__main__":
    unittest.main()
