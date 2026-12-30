"""Verification and negative controls for RE-002-i3929-serde-vec-seq-deserializer-census."""
import copy
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-serde-vec-seq-deserializer-census"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_vs_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SerdeVecSeqDeserializerCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-serde-vec-seq-deserializer-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_vs/Cargo.toml', 'harness/bin_vs/src/main.rs', 'harness/lib_vs/Cargo.toml', 'harness/lib_vs/src/lib.rs', 'licenses.json', 'offline.log'])
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 10)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        for rel in ("harness/lib_vs/src/lib.rs", "harness/bin_vs/src/main.rs"):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertGreaterEqual(len(licenses), 15)
        for pkg, lic in licenses.items():
            self.assertNotEqual(lic, "UNKNOWN", pkg)
            self.assertNotIn("GPL", lic, pkg)
        self.assertEqual(self.doc["window_count"], 19)
        self.assertEqual(self.doc["total_bytes"], 19499)
        self.assertEqual(self.doc["raw_equal_bytes"], 18474)
        self.assertEqual(self.doc["location_proven_windows"], 13)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertNotIn("hl_i3929_vs_", r["source_symbol"])

    def comparison_inputs(self):
        path = ROOT / self.mod.COMPARISON_PACKET / "comparison.json"
        return (path, json.loads(path.read_bytes()),
                path.with_name("bodies.bin").read_bytes(),
                byte_progress.load_registry(ROOT))

    def test_duplicate_observations_replayed(self):
        path, doc, bodies, registry = self.comparison_inputs()
        duplicates = self.mod.pinned_comparison_duplicates(path, doc, registry)
        starts = {0x17bb670, 0x22a57c0, 0x2f402e0, 0x45160c0, 0x4791f60, 0x4d43b30}
        self.assertEqual(duplicates, {(s, s + 216) for s in starts})
        for row in doc["records"]:
            s, e = row["start"], row["end"]
            if (s, e) not in duplicates:
                continue
            source = doc["sources"][row["source"]]
            offset = source["source_offset"]
            body = bodies[offset:offset + e - s]
            self.assertEqual(self.fde_by_start[s], e)
            target_offset = self.text["offset"] + s - self.text["address"]
            target = self.target[target_offset:target_offset + e - s]
            self.assertTrue(byte_progress.compare(body, target, source["relocations"])["relocation_qualified"])

    def test_duplicate_observation_corruptions(self):
        _, doc, bodies, registry = self.comparison_inputs()
        row_index = next(i for i, r in enumerate(doc["records"]) if r["start"] == 0x17bb670)
        source_index = doc["records"][row_index]["source"]
        cases = [
            ("target", lambda d: d.update(target_sha256="0" * 64)),
            ("basis", lambda d: d["records"][row_index].update(basis="literals")),
            ("source digest", lambda d: d["sources"][source_index].update(source_body_sha256="0" * 64)),
            ("symbol", lambda d: d["sources"][source_index].update(symbol="unrelated")),
            ("offset", lambda d: d["sources"][source_index].update(source_offset=0)),
            ("relocation", lambda d: d["sources"][source_index]["relocations"][0].update(offset=71)),
        ]
        for name, mutate in cases:
            with self.subTest(name=name):
                bad = copy.deepcopy(doc)
                mutate(bad)
                with self.assertRaises(AssertionError):
                    self.mod.comparison_duplicates(bad, bodies, self.doc, registry)
        corrupt = bytearray(bodies)
        corrupt[doc["sources"][source_index]["source_offset"]] ^= 1
        with self.assertRaisesRegex(AssertionError, "duplicate body mismatch"):
            self.mod.comparison_duplicates(doc, corrupt, self.doc, registry)
        bad_registry = copy.deepcopy(registry)
        next(w for w in bad_registry["windows"] if w["id"] == "node115-i3929-vs-17bb670")["end"] += 1
        with self.assertRaisesRegex(AssertionError, "original census registration changed"):
            self.mod.comparison_duplicates(doc, bodies, self.doc, bad_registry)
        # A near match remains occupied; it is never excused by address alone.
        for key, delta in (("start", 1), ("end", -1), ("end", 1)):
            bad = copy.deepcopy(doc)
            row = bad["records"][row_index]
            row[key] += delta
            duplicates = self.mod.comparison_duplicates(bad, bodies, self.doc, registry)
            bounds = row["start"], row["end"]
            self.assertNotIn(bounds, duplicates)
            self.assertTrue(self.mod.overlaps_any([bounds], 0x17bb670, 0x17bb748))

    def test_duplicate_evidence_pins(self):
        path, doc, _, registry = self.comparison_inputs()
        for file in (path, path.with_name("bodies.bin"), PACKET / "census.json"):
            with self.subTest(file=file.name):
                original_read = Path.read_bytes
                def corrupted_read(candidate):
                    data = original_read(candidate)
                    return data + b"corruption" if candidate == file else data
                with patch.object(Path, "read_bytes", corrupted_read):
                    with self.assertRaisesRegex(AssertionError, "comparison evidence pin mismatch"):
                        self.mod.pinned_comparison_duplicates(path, doc, registry)
        self.assertEqual(self.mod.pinned_comparison_duplicates(
            path.with_name("unrelated.json"), doc, registry), set())

    def test_negative_controls_rejected(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN15hl_i3929_vs_lib12exercise_all17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN65_$LT$hl_i3929_vs_lib..Nc8$u20$as$u20$serde_core..de..Deserialize$GT$11deserialize17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17hdff7cc1571a426edE"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(self.mod.is_first_party_location("z_vendor/serde_core/src/de/value.rs:1096"))

        r = next(x for x in self.doc["records"] if x["locations"])
        s, e = r["start"], r["end"]
        body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        t_va, t_off = self.text["address"], self.text["offset"]
        tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]
        masked = set()
        for rel in r["relocations"]:
            off = rel["offset"]
            masked.update(range(max(0, off - 4), min(len(body), off + 12)))
        flip_i = next(i for i in range(len(body)) if i not in masked)
        bad = bytearray(body)
        bad[flip_i] ^= 0xFF
        self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"])
        self.assertNotEqual(self.fde_by_start.get(s), e - 1)

        poisoned = dict(self.loc_by_va)
        for rel in r["relocations"]:
            if rel.get("kind", rel.get("type")) == 2:
                disp = struct.unpack_from("<i", self.target, t_off + (s - t_va) + rel["offset"])[0]
                tva = s + rel["offset"] + disp - rel["addend"]
                if tva in poisoned:
                    poisoned[tva] = "/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"
                    break
        self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned, s, r["relocations"]))


if __name__ == "__main__":
    unittest.main()
