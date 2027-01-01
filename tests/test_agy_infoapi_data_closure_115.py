"""Unit tests and fail-closed controls for RE-015 #3921 node #115 info-api data closure."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-agy-infoapi-data-closure"
SHARD = ROOT / "research/data-windows/agy-infoapi-closure-data.json"
TARGET = ROOT / "artifacts/node/115/hl-node"

spec = importlib.util.spec_from_file_location("agy_infoapi_data_closure_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AgyInfoApiDataClosure115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_packet(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = [line.strip().split("  ", 1) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 5)
        for want, name in rows:
            got = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")
        files = {p.relative_to(PACKET).as_posix() for p in sorted(PACKET.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_shard_schema_and_counts(self):
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(shard["windows"], [])
        self.assertEqual(len(shard["data_windows"]), 223)
        self.assertEqual(sum(w["size"] for w in shard["data_windows"]), 9461)
        self.assertEqual(doc["total_objects"], 229)
        self.assertEqual(doc["total_bytes"], 10101)
        self.assertEqual(doc["total_relocations"], 344)
        for w in shard["data_windows"]:
            if w["section"] in (".data.rel.ro", ".data"):
                self.assertIsInstance(w["relocations"], dict)
                self.assertEqual(set(w["relocations"].keys()), {"path", "pointer"})
            else:
                self.assertIsNone(w["relocations"])

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_byte_progress_compare_data_all_223_windows(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        raw, secs, rela_dyn = verify.parse_node(ROOT)
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        rec_doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        data_bin = (PACKET / "data.bin").read_bytes()
        for w in shard["data_windows"]:
            sec = secs[w["section"]]
            va, sz = int(w["address"]), int(w["size"])
            off = sec["offset"] + (va - sec["address"])
            tgt = raw[off : off + sz]
            src = data_bin[w["source"]["offset"] : w["source"]["offset"] + w["source"]["length"]]
            rels = []
            if w["relocations"] is not None:
                cur = rec_doc
                for k in w["relocations"]["pointer"]:
                    cur = cur[k]
                rels = cur
            res = byte_progress.compare_data(src, tgt, rels, rela_dyn, va)
            self.assertTrue(res["relocation_qualified"], f"compare_data failed for {w['id']}: {res}")
            self.assertEqual(res["non_relocation_difference_offsets"], [], f"non-reloc diffs for {w['id']}")

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_and_controls_pure_stdlib(self):
        n, nb, nrel = verify.verify_all(ROOT)
        self.assertEqual((n, nb, nrel), (229, 10101, 344))
        verify.self_test(ROOT)


if __name__ == "__main__":
    unittest.main()
