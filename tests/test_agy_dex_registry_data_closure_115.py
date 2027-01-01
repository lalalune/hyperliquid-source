"""Unit tests and fail-closed controls for RE-007 node #115 dex-registry Pillar 4 data closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-agy-dex-registry-data-closure"
SHARD = ROOT / "research/data-windows/agy-dex-registry-closure-data.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyDexRegistryDataClosure115Tests(unittest.TestCase):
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
            for p in sorted(PKT.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_shard_schema_matches_records_and_data_bin(self):
        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        data_bin = (PKT / "data.bin").read_bytes()
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(shard["windows"], [])
        self.assertEqual(len(shard["data_windows"]), 75)
        self.assertEqual(len(doc["records"]), 75)
        self.assertEqual(len(doc["pointer_only_records"]), 5)
        self.assertEqual(len(data_bin), 1876)
        self.assertEqual(doc["total_bytes"], 1876)
        self.assertEqual(doc["pointer_only_bytes"], 40)
        # Ensure 0x6484140 (owned by agy-infoapi-closure-data.json) is excluded from shard
        addrs = {w["address"] for w in shard["data_windows"]}
        self.assertNotIn(0x6484140, addrs)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_pure_stdlib_and_negative_controls(self):
        mod = _load("agy_dex_registry_data_closure_verify", PKT / "verify.py")
        mod.self_test(ROOT)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_byte_progress_compare_data_accepts_every_shard_window(self):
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


if __name__ == "__main__":
    unittest.main()
