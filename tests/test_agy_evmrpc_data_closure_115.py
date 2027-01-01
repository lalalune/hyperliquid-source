"""Offline unit tests and fail-closed controls for RE-011 node #115 evm-rpc Pillar 4 data closure."""
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-node115-agy-evmrpc-data-closure"
SHARD_REL = "research/data-windows/agy-evmrpc-closure-data.json"
SHARD = ROOT / SHARD_REL
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyEvmRpcDataClosure115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_packet(self):
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        rows = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(rows), 5)
        for want, name in rows:
            got = hashlib.sha256((PKT / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")
        files = {
            p.relative_to(PKT).as_posix()
            for p in sorted(PKT.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_clean_room_source_has_no_asm_or_byte_transplantation(self):
        src = (PKT / "src.rs").read_text(encoding="utf-8")
        for forbidden in ("asm!", "global_asm!", "include_bytes!", "unsafe {"):
            self.assertNotIn(forbidden, src, f"forbidden construct {forbidden!r} in src.rs")
        self.assertIn("format_args!", src)
        self.assertIn("jt_entry", src)

    def test_shard_schema_counts_and_non_overlap(self):
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(shard["windows"], [])
        self.assertNotIn("shards", shard)
        wins = shard["data_windows"]
        self.assertEqual(len(wins), 30)
        self.assertEqual(sum(w["size"] for w in wins), 865)
        self.assertEqual(sum(1 for w in wins if w["section"] == ".rodata"), 24)
        self.assertEqual(sum(1 for w in wins if w["section"] == ".data.rel.ro"), 6)
        for w in wins:
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "evm-rpc")
            self.assertNotIn("dependency", w)
            if w["section"] == ".data.rel.ro":
                self.assertIsInstance(w["relocations"], dict)
            else:
                self.assertIsNone(w["relocations"])

        reg = json.loads((ROOT / "research/data-windows.json").read_text(encoding="utf-8"))
        if SHARD_REL in reg.get("shards", []):
            for rel in (
                "research/work-items/RE-011-node115-agy-evmrpc-data-closure/data.bin",
                "research/work-items/RE-011-node115-agy-evmrpc-data-closure/records.json",
                SHARD_REL,
            ):
                if rel in reg.get("evidence_sha256", {}):
                    self.assertEqual(
                        reg["evidence_sha256"][rel],
                        hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
                        rel,
                    )

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_self_test_pure_stdlib(self):
        mod = _load("agy_evmrpc_data_closure_verify", PKT / "verify.py")
        mod.self_test(ROOT)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_byte_progress_compare_data_accepts_all_30_windows(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp

        raw = TARGET.read_bytes()
        e_shoff, = struct.unpack_from("<Q", raw, 40)
        e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", raw, 58)
        shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstr * e_shent + 24)[0]
        secs = {}
        for i in range(e_shnum):
            o = e_shoff + i * e_shent
            no, stype, flags, va, fo, sz = struct.unpack_from("<IIQQQQ", raw, o)
            nm = raw[shstr_off + no : raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
            secs[nm] = dict(address=va, offset=fo, size=sz, type=stype, flags=flags)
        rd = secs[".rela.dyn"]
        rela_dyn = {}
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
            rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)

        shard = bp.loads_evidence(SHARD.read_text(encoding="utf-8"))
        recs = bp.loads_evidence((PKT / "records.json").read_text(encoding="utf-8"))
        data_bin = (PKT / "data.bin").read_bytes()

        for item in shard["data_windows"]:
            sec = secs[item["section"]]
            self.assertNotEqual(sec["type"], 8)
            self.assertEqual(sec["flags"] & 4, 0)
            off = sec["offset"] + item["address"] - sec["address"]
            captured = raw[off : off + item["size"]]
            self.assertEqual(bp.digest(captured), item["target_body_sha256"])
            b0 = item["source"]["offset"]
            ln = item["source"]["length"]
            src = data_bin[b0 : b0 + ln]
            self.assertEqual(bp.digest(src), item["source"]["body_sha256"])
            ref = item["relocations"]
            rels = recs[ref["pointer"][0]][ref["pointer"][1]][ref["pointer"][2]] if ref else []
            res = bp.compare_data(src, captured, rels, rela_dyn, item["address"])
            self.assertTrue(res["raw_equal"], item["id"])
            self.assertTrue(res["relocation_qualified"], item["id"])


if __name__ == "__main__":
    unittest.main()
