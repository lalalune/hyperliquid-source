"""Tests for RE-002 #11363 Rust forward-predicted .rela.dyn Wave 7 packet."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7"
SHARD_REL = "research/data-windows/rela-dyn-rust-forward-w7.json"
SHARD = ROOT / SHARD_REL
NODE = ROOT / "artifacts/node/115/hl-node"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))


class TestRelaDynRustForwardW7115(unittest.TestCase):
    def test_manifest_complete_and_valid(self):
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 6)
        listed = set()
        for line in lines:
            want, rel = line.split(None, 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, rel)
            listed.add(rel)
        actual = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file() and p.name != "MANIFEST.sha256"}
        self.assertEqual(listed, actual, "MANIFEST.sha256 must cover 100% of packet files")

    def test_shard_pins_and_summary(self):
        doc = json.loads(SHARD.read_text(encoding="utf-8"))
        ws = doc["data_windows"]
        self.assertEqual(sum(w["size"] for w in ws), 4704)
        self.assertEqual(len(ws), 143)
        summary = json.loads((PACKET / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["net_new_records"], 196)
        self.assertEqual(summary["net_new_bytes"], 4704)
        self.assertEqual(summary["windows"], 143)
        self.assertEqual(summary["wrong"], 0)
        self.assertEqual(summary["missing"], 0)
        self.assertEqual(sum(summary["by_engine"].values()), 196)
        reg = json.loads((ROOT / "research/data-windows.json").read_text(encoding="utf-8"))
        self.assertIn(SHARD_REL, reg["shards"])
        for rel in (
            "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7/relocations.tsv",
            "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7/rela.bin",
        ):
            self.assertEqual(
                reg["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )

    def test_committed_evidence_text_clean(self):
        import test_committed_evidence_text as tcet

        for p in (
            SHARD,
            ROOT / "research/data-windows.json",
            PACKET / "README.md",
            PACKET / "summary.json",
            PACKET / "relocations.tsv",
            PACKET / "offline.log",
            PACKET / "MANIFEST.sha256",
        ):
            _, fault = tcet.examine(p)
            self.assertIsNone(fault, f"CommittedEvidenceText fault in {p}: {fault}")

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_compare_data_and_zero_overlaps(self):
        import byte_progress

        doc = json.loads(SHARD.read_text(encoding="utf-8"))
        ws = doc["data_windows"]
        reg = json.loads((ROOT / "research/data-windows.json").read_text(encoding="utf-8"))
        # Verify byte_progress.compare_data accepts every Wave 7 window as raw-equal
        from elftools.elf.elffile import ELFFile
        with NODE.open("rb") as f:
            sec = ELFFile(f).get_section_by_name(".rela.dyn")
            r_base, r_data = sec["sh_addr"], sec.data()
        rela_bin = (PACKET / "rela.bin").read_bytes()
        for w in ws:
            src = w["source"]
            s_bytes = rela_bin[src["offset"] : src["offset"] + src["length"]]
            off = w["address"] - r_base
            t_bytes = r_data[off : off + w["size"]]
            res = byte_progress.compare_data(s_bytes, t_bytes, [], {}, w["address"])
            self.assertTrue(res.get("raw_equal"), f"compare_data failed for {w['id']}: {res}")
        # Verify zero overlap across all registered .rela.dyn data_windows
        intervals = []
        for srel in reg["shards"]:
            sp = ROOT / srel
            if not sp.is_file():
                continue
            sd = json.loads(sp.read_text(encoding="utf-8"))
            for w in sd.get("data_windows", []):
                if w.get("section") == ".rela.dyn":
                    intervals.append((w["address"], w["address"] + w["size"], srel))
        intervals.sort()
        for i in range(1, len(intervals)):
            self.assertLessEqual(intervals[i - 1][1], intervals[i][0], f"Overlap: {intervals[i-1]} vs {intervals[i]}")

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            res = subprocess.run(
                [sys.executable, "-O", "-B", str(PACKET / "predict.py"), flag],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{flag} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
