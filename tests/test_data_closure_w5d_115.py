"""Unit tests and fail-closed controls for RE-002 #11363 node #115 Wave 5d data closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11363-data-closure-w5d-115"
SHARD = ROOT / "research/data-windows/data-closure-w5d-115.json"
INDEX = ROOT / "research/data-windows.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DataClosureW5dNode115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_all_packet_files(self):
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        rows = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(rows), 7)
        for want, name in rows:
            got = hashlib.sha256((PKT / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {PKT.name}/{name}")
        files = {
            p.relative_to(PKT).as_posix()
            for p in PKT.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_shard_schema_index_pins_and_rule4_exclusion(self):
        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        dw = json.loads(INDEX.read_text(encoding="utf-8"))
        data_bin = (PKT / "data.bin").read_bytes()

        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(shard["windows"], [])
        self.assertEqual(len(shard["data_windows"]), 230)
        self.assertEqual(len(doc["records"]), 230)
        self.assertEqual(len(doc["pointer_only_records"]), 14)
        self.assertEqual(len(data_bin), 9314)
        self.assertEqual(doc["total_bytes"], 9314)
        self.assertEqual(doc["total_direct_refs"], 222)
        self.assertEqual(doc["total_pointer_reached"], 11)
        self.assertEqual(doc["shard_reloc_slots"], 61)
        self.assertEqual(doc["pointer_only_bytes"], 1008)
        self.assertEqual(doc["pointer_only_reloc_slots"], 126)
        self.assertEqual(
            doc["per_component"],
            {
                "info-api": {"objects": 11, "bytes": 244, "direct_refs": 11, "pointer_reached": 0},
                "orderbook": {"objects": 72, "bytes": 1542, "direct_refs": 68, "pointer_reached": 4},
                "risk": {"objects": 147, "bytes": 7528, "direct_refs": 143, "pointer_reached": 7},
            },
        )

        # Rule 4: none of the 14 pointer-only VAs may appear in the shard.
        shard_addrs = {w["address"] for w in shard["data_windows"]}
        ptr_addrs = {r["address"] for r in doc["pointer_only_records"]}
        self.assertTrue(shard_addrs.isdisjoint(ptr_addrs))

        # Index wiring & SHA-256 pins
        shard_rel = "research/data-windows/data-closure-w5d-115.json"
        self.assertIn(shard_rel, dw["shards"])
        for rel in (
            shard_rel,
            "research/work-items/RE-002-i11363-data-closure-w5d-115/data.bin",
            "research/work-items/RE-002-i11363-data-closure-w5d-115/records.json",
        ):
            want = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(dw["evidence_sha256"].get(rel), want, f"pin mismatch for {rel}")

    def test_committed_evidence_text_zero_faults(self):
        mod = _load("test_committed_evidence_text", ROOT / "tests/test_committed_evidence_text.py")
        for rel in (
            "research/data-windows.json",
            "research/data-windows/data-closure-w5d-115.json",
            "research/work-items/RE-002-i11363-data-closure-w5d-115/README.md",
            "research/work-items/RE-002-i11363-data-closure-w5d-115/records.json",
            "research/work-items/RE-002-i11363-data-closure-w5d-115/offline.log",
        ):
            _, fault = mod.examine(ROOT / rel)
            self.assertIsNone(fault, f"evidence text fault in {rel}: {fault}")

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_pure_stdlib_and_negative_controls(self):
        mod = _load("data_closure_w5d_verify", PKT / "verify.py")
        mod.self_test(ROOT)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_byte_progress_compare_data_accepts_every_window_and_rejects_pointer_only(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp

        raw = TARGET.read_bytes()
        secs = {s["name"]: s for s in bp.sections(raw)}
        rela = secs[".rela.dyn"]
        dyn = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot = int.from_bytes(raw[off : off + 8], "little")
            info = int.from_bytes(raw[off + 8 : off + 16], "little")
            add = int.from_bytes(raw[off + 16 : off + 24], "little", signed=True)
            dyn[slot] = (info & 0xFFFFFFFF, add)

        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        recs = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        dbin = (PKT / "data.bin").read_bytes()
        for w in shard["data_windows"]:
            s = secs[w["section"]]
            start, sz = w["address"], w["size"]
            off = s["offset"] + start - s["address"]
            tgt = raw[off : off + sz]
            src = dbin[w["source"]["offset"] : w["source"]["offset"] + w["source"]["length"]]
            rel = []
            if w["relocations"]:
                val = recs
                for k in w["relocations"]["pointer"]:
                    val = val[k]
                rel = val
            res = bp.compare_data(src, tgt, rel, dyn, start)
            self.assertTrue(res["raw_equal"], f"not raw_equal at {start:#x}")
            self.assertTrue(res["relocation_qualified"], f"not relocation_qualified at {start:#x}")

        # Negative Rule-4 check: tools/byte_progress.compare_data must reject pointer-only records.
        for pr in recs["pointer_only_records"]:
            s = secs[pr["section"]]
            start, sz = pr["address"], pr["size"]
            off = s["offset"] + start - s["address"]
            tgt = raw[off : off + sz]
            with self.assertRaises(ValueError):
                bp.compare_data(b"\x00" * sz, tgt, pr["relocations"], dyn, start)


if __name__ == "__main__":
    unittest.main()
