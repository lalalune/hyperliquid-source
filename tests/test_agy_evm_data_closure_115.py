"""Offline unit tests and fail-closed controls for RE-011 #3918 node #115 evm Wave 1 Data Closure."""
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-agy-evm-data-closure"
SHARD = ROOT / "research/data-windows/agy-evm-closure-data.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load_verify():
    spec = importlib.util.spec_from_file_location("agy_evm_data_closure_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAgyEvmDataClosure115(unittest.TestCase):
    def test_manifest_sha256_covers_packet(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        rows = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(rows), 8)
        for want, rel in rows:
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {rel}")
        actual = {
            p.relative_to(PACKET).as_posix()
            for p in sorted(PACKET.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual({rel for _, rel in rows}, actual - {"MANIFEST.sha256"})

    def test_shard_schema_and_record_counts(self):
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        recs = doc["records"]
        wins = shard["data_windows"]

        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(shard["windows"], [])
        self.assertEqual(len(recs), 124)
        self.assertEqual(doc["total_bytes"], 2777)
        self.assertEqual(len(wins), 120)
        self.assertEqual(sum(w["size"] for w in wins), 2625)
        self.assertEqual(sum(1 for w in wins if w["section"] == ".rodata"), 108)
        self.assertEqual(sum(1 for w in wins if w["section"] == ".data.rel.ro"), 8)
        self.assertEqual(sum(1 for w in wins if w["section"] == ".data"), 4)

        for w in wins:
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "evm")
            self.assertNotIn("start", w)
            self.assertNotIn("end", w)
            if w["section"] in (".data.rel.ro", ".data"):
                self.assertIsInstance(w["relocations"], dict)
                self.assertEqual(w["relocations"]["path"],
                                 "research/work-items/RE-011-node115-agy-evm-data-closure/records.json")
                ptr = w["relocations"]["pointer"]
                self.assertEqual(len(ptr), 3)
                self.assertEqual(ptr[0], "records")
                self.assertEqual(ptr[2], "relocations")
                rec_rel = recs[ptr[1]]["relocations"]
                self.assertIsInstance(rec_rel, list)
                self.assertGreater(len(rec_rel), 0)
                self.assertLess(len(rec_rel) * 8, w["size"])
            else:
                self.assertIsNone(w["relocations"])

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_self_test_pure_stdlib(self):
        mod = _load_verify()
        mod.self_test(ROOT)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_byte_progress_compare_data_accepts_every_shard_window(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        from elf_index import sections

        raw = TARGET.read_bytes()
        all_secs = {s["name"]: s for s in sections(raw)}
        rela = all_secs[".rela.dyn"]
        dynamic = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", raw, off)
            dynamic[slot] = (info & 0xFFFFFFFF, addend)

        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        data_bin = (PACKET / "data.bin").read_bytes()
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        wins = shard["data_windows"]

        total_relocs = 0
        for w in wins:
            sec = all_secs[w["section"]]
            va, sz = w["address"], w["size"]
            fo = sec["offset"] + (va - sec["address"])
            tgt = raw[fo : fo + sz]
            src_off = w["source"]["offset"]
            src = data_bin[src_off : src_off + sz]
            rels = []
            if w["relocations"]:
                val = doc
                for k in w["relocations"]["pointer"]:
                    val = val[k]
                rels = val
                total_relocs += len(rels)
            res = byte_progress.compare_data(src, tgt, rels, dynamic, va)
            self.assertTrue(res["raw_equal"], f"not raw_equal: {w['id']}")
            self.assertTrue(res["relocation_qualified"], f"not relocation_qualified: {w['id']}")
        self.assertEqual(total_relocs, 39)


if __name__ == "__main__":
    unittest.main()
