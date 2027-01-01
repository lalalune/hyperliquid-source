"""Unit tests and fail-closed controls for RE-004 node #115 assets Pillar 4 data closure."""
import glob
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-node115-agy-assets-data-closure"
SHARD = ROOT / "research/data-windows/agy-assets-closure-data.json"
SHARD_REL = "research/data-windows/agy-assets-closure-data.json"
RECORDS_REL = "research/work-items/RE-004-node115-agy-assets-data-closure/records.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyAssetsDataClosure115Tests(unittest.TestCase):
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
        self.assertEqual(len(shard["data_windows"]), 30)
        self.assertEqual(len(doc["records"]), 30)
        self.assertEqual(len(doc["pointer_only_records"]), 7)
        self.assertEqual(len(data_bin), 722)
        self.assertEqual(doc["total_bytes"], 722)
        self.assertEqual(doc["pointer_only_bytes"], 88)
        # Ensure 0x7c87ef/0x7c87ff (agy-action-dispatch-closure-data.json) and 0x7bbfcf (upstream) are excluded
        addrs = {w["address"] for w in shard["data_windows"]}
        self.assertNotIn(0x7C87EF, addrs)
        self.assertNotIn(0x7C87FF, addrs)
        self.assertNotIn(0x7BBFCF, addrs)
        # Ensure relocations use pointer format (never inline list)
        for idx, w in enumerate(shard["data_windows"]):
            if w["section"] == ".data.rel.ro":
                self.assertEqual(
                    w["relocations"],
                    {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]},
                )
            else:
                self.assertIsNone(w["relocations"])

    def test_zero_overlaps_against_wired_and_staged_shards(self):
        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        new_spans = sorted(
            [(int(w["address"]), int(w["address"]) + int(w["size"])) for w in shard["data_windows"]]
            + [(int(r["address"]), int(r["address"]) + int(r["size"])) for r in doc["pointer_only_records"]]
        )
        for i in range(1, len(new_spans)):
            self.assertGreaterEqual(new_spans[i][0], new_spans[i - 1][1], "internal overlap")

        dw = json.loads((ROOT / "research/data-windows.json").read_text(encoding="utf-8"))
        other_paths = set(dw.get("shards", []))
        for p in sorted(glob.glob(str(ROOT / "research/data-windows/agy-*.json"))):
            other_paths.add(Path(p).relative_to(ROOT).as_posix())
        other_paths.discard(SHARD_REL)

        other_spans = []
        for w in dw.get("data_windows", []):
            if w.get("target") in (None, "node115"):
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
        for sp in sorted(other_paths):
            sd = json.loads((ROOT / sp).read_text(encoding="utf-8"))
            for w in sd.get("data_windows", []) + sd.get("windows", []):
                if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                    s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                    other_spans.append((s, s + int(w["size"])))
        other_spans.sort()

        j = 0
        for ns, ne in new_spans:
            while j < len(other_spans) and other_spans[j][1] <= ns:
                j += 1
            if j < len(other_spans):
                os_, oe = other_spans[j]
                self.assertGreaterEqual(
                    os_, ne, f"overlap [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})"
                )

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_pure_stdlib_and_negative_controls(self):
        mod = _load("agy_assets_data_closure_verify", PKT / "verify.py")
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
