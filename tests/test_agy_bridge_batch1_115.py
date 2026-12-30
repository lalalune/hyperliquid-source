"""Offline verification tests for node #115 Bridge Batch 1 (0x154ad50, 0x3675e90)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-node115-agy-bridge-batch1"
SHARD = ROOT / "research" / "byte-windows" / "agy-bridge-batch1.json"
NODE_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"

sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class TestAgyBridgeBatch1(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-agy-bridge-batch1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cache_lookup/Cargo.lock', 'cache_lookup/Cargo.toml', 'cache_lookup/src/lib.rs', 'records.json', 'verify.py', 'vsu/dep.rs', 'vsu/vsu.rs'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text().splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 9)
        for ln in lines:
            digest, rel = ln.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")

    def test_verify_script_check(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("CHECK PASS", res.stdout)

    def test_registry_and_byte_progress_compare(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        shard_data = json.loads(SHARD.read_text())
        self.assertEqual(len(shard_data["windows"]), 2)

        # Verify evidence_sha256 pins in byte-windows.json
        for fname in ("bodies.bin", "records.json"):
            rel = f"research/work-items/RE-011-node115-agy-bridge-batch1/{fname}"
            expected = hashlib.sha256((PACKET / fname).read_bytes()).hexdigest()
            self.assertEqual(reg["evidence_sha256"].get(rel), expected)

        # Verify 0 overlaps between our 2 windows and all registered node115 windows
        our_ids = {w["id"] for w in shard_data["windows"]}
        our_ranges = [(w["start"], w["end"], w["id"]) for w in shard_data["windows"]]
        for w in reg["windows"]:
            if w.get("target") != "node115" or w["id"] in our_ids:
                continue
            for s, e, oid in our_ranges:
                self.assertFalse(s < w["end"] and w["start"] < e, f"{oid} overlaps {w.get(chr(105)+chr(100))}")

        # Verify both windows pass byte_progress.compare directly against hl-node
        hl = NODE_PATH.read_bytes()
        import struct
        (e_shoff,) = struct.unpack_from("<Q", hl, 40)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", hl, 58)
        shs = [struct.unpack_from("<IIQQQQIIQQ", hl, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        strtab = hl[shs[e_shstrndx][4] : shs[e_shstrndx][4] + shs[e_shstrndx][5]]
        text = next(s for s in shs if strtab[s[0] : strtab.index(0, s[0])] == b".text")
        bodies = (PACKET / "bodies.bin").read_bytes()
        records = json.loads((PACKET / "records.json").read_text())

        # A later packet may have filled the fields; the row it replaced must be the one of this packet.
        chain = ReplacedRows(ROOT, reg)
        ours = "research/work-items/RE-011-node115-agy-bridge-batch1/bodies.bin"
        for w in shard_data["windows"]:
            w = chain.pinned(w, lambda old: old["source"]["path"] == ours)
            src = w["source"]
            body = bodies[src["offset"] : src["offset"] + src["length"]]
            t_off = text[4] + (w["start"] - text[3])
            target_bytes = hl[t_off : t_off + (w["end"] - w["start"])]
            relocs = records
            for part in w["relocations"]["pointer"]:
                relocs = relocs[part]
            cmp_res = byte_progress.compare(body, target_bytes, relocs)
            self.assertTrue(cmp_res["relocation_qualified"], f"{w.get(chr(105)+chr(100))}: {cmp_res}")
            self.assertEqual(cmp_res["non_relocation_difference_offsets"], [])


if __name__ == "__main__":
    unittest.main()
