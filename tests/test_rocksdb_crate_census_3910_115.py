"""Verification and negative controls for RE-009-i3910-rocksdb-crate-census (node #115, Refs #3910)."""
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-009-i3910-rocksdb-crate-census"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i3910_rocks_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RocksdbCrateCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.assertEqual(self.doc["target_sha256"], TARGET_SHA256)
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-rocksdb-crate-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'check.sh', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 10)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(_sha(p.read_bytes()), digest, rel)

    def test_placement_input_requires_exact_archive_and_sole_owner(self):
        bw = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        owner = next(w for w in bw["windows"] if w["id"] == "node115-i3910-rocks-2455f90")
        prior = owner["prior_candidate"]
        inputs = Path(owner["evidence"]).with_name("inputs.json")
        row = next(r for r in json.loads((ROOT / inputs).read_bytes()) if r["id"] == owner["id"])
        pins = {r["evidence"]: bw["evidence_sha256"][r["evidence"]] for r in (owner, prior)}
        registry = {"windows": [owner], "evidence_sha256": pins}
        with tempfile.TemporaryDirectory() as tmp, patch.object(self.mod, "ROOT", Path(tmp)):
            root = Path(tmp)
            for rel in pins:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_bytes((ROOT / rel).read_bytes())

            def occupied(*candidates):
                (root / "research/byte-windows.json").write_text(json.dumps(registry))
                (root / inputs).write_text(json.dumps(candidates))
                return self.mod.overlaps_any(self.mod.load_occupied_intervals(), owner["start"], owner["end"])

            self.assertFalse(occupied(row))
            self.assertTrue(occupied(row, row))
            self.assertTrue(occupied(dict(row, id="other")))
            self.assertTrue(occupied(dict(row, end=row["end"] - 1)))
            self.assertTrue(occupied(dict(row, dependency="rust-core")))
            self.assertTrue(occupied(dict(row, target_body_sha256=owner["target_body_sha256"])))
            for role in ("prior", "object"):
                for key in ("source", "relocations"):
                    bad = json.loads(json.dumps(row))
                    bad[role][key]["path"] += ".other"
                    self.assertTrue(occupied(bad), (role, key))
            bad = json.loads(json.dumps(row))
            bad["object"]["source"]["offset"] = False  # False == 0 in Python
            self.assertTrue(occupied(bad))
            # A second owner even in a shard must turn the input into a conflict.
            shard = "research/other.json"
            (root / shard).write_text(json.dumps({"schema_version": 1, "windows": [dict(owner, id="other")]}))
            registry["shards"] = [shard]
            self.assertTrue(occupied(row))
            del registry["shards"]
            for report in (owner["evidence"], prior["evidence"]):
                original = pins.pop(report)
                self.assertTrue(occupied(row), report)
                pins[report] = "0" * 64
                self.assertTrue(occupied(row), report)
                pins[report] = original
                # A repeat measurement with the same extent and digest
                # still fails authentication if the report bytes changed.
                document = root / report
                before = document.read_bytes()
                document.write_bytes(before + b"\n")
                self.assertTrue(occupied(row), report)
                document.write_bytes(before)
                self.assertFalse(occupied(row), report)

    def test_harness_licenses_and_attribution(self):
        src = (PACKET / "harness/src/main.rs").read_text()
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("unsafe ", src)
        self.assertIn("#[global_allocator]", src)
        toml = (PACKET / "harness/Cargo.toml").read_text()
        self.assertIn('rocksdb = "=0.21.0"', toml)
        self.assertIn('tikv-jemallocator = "=0.6.0"', toml)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertEqual(licenses["rocksdb 0.21.0"], "Apache-2.0")
        self.assertIn("librocksdb-sys 0.11.0+8.1.1", licenses)
        self.assertNotIn("UNKNOWN", licenses.values())
        self.assertEqual(self.doc["window_count"], 8)
        self.assertEqual(self.doc["window_count"], len(self.doc["records"]))
        self.assertEqual(self.doc["total_bytes"], 2262)
        self.assertEqual(self.doc["raw_equal_bytes"], 1890)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        seen = set()
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "storage")
            self.assertEqual((r["crate"], r["crate_version"]), ("rocksdb", "0.21.0"))
            self.assertTrue(r["id"].startswith("node115-i3910-rocks-"))
            self.assertNotIn("hl_rocks_probe", r["source_symbol"])
            self.assertIsNotNone(self.mod.classify_symbol(r["source_symbol"]))
            self.assertNotIn(r["id"], seen)
            seen.add(r["id"])

    def test_classification_controls(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN14hl_rocks_probe4main17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN5tokio7runtime4park17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN7rocksdb8ffi_util8to_cpath17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol(
            "_ZN4core3ptr62drop_in_place$LT$rocksdb..db_options..OptionsMustOutliveDB$GT$17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol(
            "_ZN60_$LT$rocksdb..Error$u20$as$u20$core..fmt..Display$GT$3fmt17h0000000000000000E"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/db/src/db_hub.rs:51"))
        self.assertFalse(self.mod.is_first_party_location(
            "/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db_options.rs:3195"))

    def test_negative_byte_and_location_controls(self):
        t_va, t_off = self.text["address"], self.text["offset"]
        for r in self.doc["records"]:
            s, e = r["start"], r["end"]
            body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
            tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]
            self.assertTrue(byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"])
            masked = set()
            for rel in r["relocations"]:
                off = rel["offset"]
                masked.update(range(max(0, off - 4), min(len(body), off + 12)))
            flip_i = next(i for i in range(len(body)) if i not in masked)
            bad = bytearray(body)
            bad[flip_i] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], r["id"])
            self.assertEqual(self.fde_by_start.get(s), e)
        loc_rec = next(x for x in self.doc["records"] if x["locations"])
        self.assertEqual(loc_rec["start"], 0x2A0E680)
        self.assertEqual(loc_rec["locations"], ["/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db_options.rs:3195"])
        s = loc_rec["start"]
        poisoned = dict(self.loc_by_va)
        for rel in loc_rec["relocations"]:
            if rel["kind"] == 2:
                disp = struct.unpack_from("<i", self.target, t_off + (s - t_va) + rel["offset"])[0]
                tva = s + rel["offset"] + disp - rel["addend"]
                if tva in poisoned:
                    poisoned[tva] = "/home/ubuntu/hl/code_Mainnet/db/src/db_hub.rs:51"
                    break
        self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned, s, loc_rec["relocations"]))

    def test_deps_wave_placement_excluded(self):
        self.assertNotIn(0x5A51180, [r["start"] for r in self.doc["records"]])
        dw = json.loads((ROOT / "research/work-items/RE-002-node115-deps-wave-copies/comparison.json").read_text())
        self.assertEqual((dw["records"][1173]["start"], dw["records"][1173]["end"]), (0x5A51180, 0x5A51221))

    def test_binding_gate(self):
        statuses = {}
        for r in self.doc["records"]:
            for b in r["bindings"]:
                statuses[b["status"]] = statuses.get(b["status"], 0) + 1
        self.assertEqual(statuses, {"consistent": 78, "local-copy": 12, "section-local": 8})
        drops = [r for r in self.doc["records"] if "DBCommon" in r["source_symbol"] and "drop_in_place" in r["source_symbol"]]
        self.assertEqual([hex(r["start"]) for r in drops], ["0x2a98450", "0x2c869b0", "0x5a3e6f0"])
        for r in drops:
            close = {b["destination"] for b in r["bindings"] if b["symbol"] == "rocksdb_close"}
            self.assertEqual(close, {0x64E20F8})
        rec = drops[0]
        rel = rec["relocations"][0]
        good = self.mod.binding_destination(self.target, self.text, rec["start"], rel)
        self.assertEqual(good, rec["bindings"][0]["destination"])
        self.assertNotEqual(self.mod.binding_destination(self.target, self.text, rec["start"] + 16, rel), good)

    def test_staged_byte_progress_load_coverage(self):
        delta = self.mod.build_delta(self.doc["records"], _sha(self.bodies), _sha((PACKET / "census.json").read_bytes()))
        self.assertEqual(len(delta["windows"]), self.doc["window_count"])
        self.assertTrue(all(w["component"] == "storage" for w in delta["windows"]))
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prefix = self.mod.WINDOW_PREFIX
        bw["windows"] = [w for w in bw["windows"] if not w["id"].startswith(prefix)]
        bw["windows"].extend(delta["windows"])
        bw["evidence_sha256"].update(delta["evidence_sha256"])
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=ROOT / "work", suffix=".json", mode="w", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(bw, tmp)
        try:
            cov = byte_progress.load_coverage(ROOT, tmp_path.relative_to(ROOT).as_posix(), components)
        finally:
            tmp_path.unlink(missing_ok=True)
        rows = [r for r in cov["windows"] if r["id"].startswith(prefix)]
        self.assertEqual(len(rows), self.doc["window_count"])
        self.assertEqual(sum(r["bytes"] for r in rows), self.doc["total_bytes"])
        self.assertEqual(sum(r["raw_equal_bytes"] for r in rows), self.doc["raw_equal_bytes"])
        self.assertTrue(all(r["relocation_qualified"] for r in rows))


if __name__ == "__main__":
    unittest.main()
