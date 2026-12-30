"""Replay of RE-001-node115-token-info-pretty-2926800 from its committed body and records (no build)."""
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-token-info-pretty-2926800"
START, END = 0x2926800, 0x2926B57


class TokenInfoPrettySecond(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-genesis-account-cleanup"))
        sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-runtime-config-rmp"))
        import replay
        from elftools.elf.elffile import ELFFile
        cls.replay = replay
        cls.image = replay.prior.NODE.read_bytes()
        cls.elf = ELFFile(io.BytesIO(cls.image))
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.raw = (PACKET / "objects.bin").read_bytes()

    def read(self, a, n):
        pos, = self.elf.address_offsets(a, n)
        return self.image[pos:pos+n]

    def test_body_matches_outside_relocations(self):
        row, = self.doc["records"]
        self.assertEqual((row["start"], row["end"]), (START, END))
        native = self.read(START, END - START)
        self.assertEqual(hashlib.sha256(native).hexdigest(), row["target_body_sha256"])
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), row["source_body_sha256"])
        metrics = self.replay.check(START, self.raw, row["relocations"], b"", native, b"")
        self.assertEqual(metrics["raw_equal_bytes"], 736)
        self.assertEqual(metrics["equal_non_relocation_bytes"], 727)
        self.assertEqual(len(row["relocations"]), 32)
        for i in range(0, END - START, 5):
            bad = bytearray(native)
            bad[i] ^= 1
            with self.assertRaises(AssertionError):
                self.replay.check(START, self.raw, row["relocations"], b"", bytes(bad), b"")

    def test_keys_and_parent_edge(self):
        row, = self.doc["records"]
        lits = [f["literal"] for f in row["relocations"] if "literal" in f]
        self.assertEqual(lits[:7], ["deployer", "spec", "spots", "deploy_time", "deploy_gas_wei",
                                    "deploy_gas_token", "non_circulating_users"])
        self.assertEqual(row["edges"], [[0x25457C0, 0x254592F, START]])
        keys = sorted(h["key"] for h in self.doc["helpers"].values() if "key" in h)
        self.assertEqual(keys, sorted(["evm_contract", "full_name", "seeded_usdc",
                                       "deployer_trading_fee_share", "frozen_users", "annotation"]))

    def test_credited_once(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        rows = byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]
        found = [r["id"] for r in rows if r.get("target") == "node115" and r["start"] < END and START < r["end"]]
        self.assertEqual(found, ["node115-token-info-pretty-second-2926800"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-token-info-pretty-2926800/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'check.py', 'objects.bin', 'offline.log', 'records.json', 'replies.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
