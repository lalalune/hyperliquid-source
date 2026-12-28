"""Tests for RE-001-i11363-tdata-complete (#11363): complete .tdata comparison and data windows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i11363-tdata-complete"
SHARD = ROOT / "research/data-windows/i11363-tdata-complete.json"
DATA_REG = ROOT / "research/data-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
_SPEC = importlib.util.spec_from_file_location("_i11363_tdata_complete_verify", PACKET / "verify.py")
tdata_verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(tdata_verify)
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402


class TestTdataComplete115(unittest.TestCase):
    def test_verify_and_controls(self):
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        compiled = (PACKET / "compiled.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        summary = tdata_verify.verify_records(target, compiled, doc)
        self.assertEqual(summary["symbols"], 7)
        self.assertEqual(summary["symbol_bytes"], 2834)
        self.assertEqual(summary["alignment_padding_bytes"], 14)
        self.assertEqual(summary["tdata_total_bytes"], 2848)
        self.assertEqual(summary["nonzero_qwords"], 34)
        controls = tdata_verify.run_controls(target, compiled, doc)
        self.assertEqual(len(controls), 4)

    def test_manifest_digests(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i11363-tdata-complete/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'lock_tls.rs', 'offline.log', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"MANIFEST mismatch for {rel}")

    def test_data_window_shard_registered_and_valid(self):
        reg = json.loads(DATA_REG.read_text())
        shard_rel = "research/data-windows/i11363-tdata-complete.json"
        self.assertIn(shard_rel, reg["shards"])
        for rel in (
            "research/work-items/RE-001-i11363-tdata-complete/compiled.bin",
            "research/work-items/RE-001-i11363-tdata-complete/records.json",
        ):
            self.assertIn(rel, reg["evidence_sha256"])
            self.assertEqual(
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
                reg["evidence_sha256"][rel],
            )
        shard = json.loads(SHARD.read_text())
        wins = shard["data_windows"]
        self.assertEqual(len(wins), 7)
        self.assertEqual(sum(w["size"] for w in wins), 2834)
        self.assertTrue(all(w["section"] == ".tdata" for w in wins))

        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        compiled = (PACKET / "compiled.bin").read_bytes()
        sec_map = {s["name"]: s for s in sections(target)}
        tdata = sec_map[".tdata"]
        rela = sec_map[".rela.dyn"]
        dyn = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot = int.from_bytes(target[off:off + 8], "little")
            info = int.from_bytes(target[off + 8:off + 16], "little")
            addend = int.from_bytes(target[off + 16:off + 24], "little", signed=True)
            dyn[slot] = (info & 0xffffffff, addend)

        for w in wins:
            off = tdata["offset"] + (w["address"] - tdata["address"])
            cap = target[off:off + w["size"]]
            src = compiled[w["source"]["offset"]:w["source"]["offset"] + w["source"]["length"]]
            res = byte_progress.compare_data(src, cap, [], dyn, w["address"])
            self.assertTrue(res["raw_equal"])
            self.assertEqual(res["raw_equal_bytes"], w["size"])
            self.assertEqual(res["relocation_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
