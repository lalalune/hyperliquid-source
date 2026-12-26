"""Verification and negative controls for RE-002-i3929-http-h2-hyper-tls-census."""
import copy
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-http-h2-hyper-tls-census"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_h2_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HttpH2HyperTlsCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual({rel for _, rel in entries}, {'README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'offline.log', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/lib_h2/Cargo.toml', 'harness/lib_h2/src/lib.rs', 'harness/bin_h2/Cargo.toml', 'harness/bin_h2/src/main.rs'})
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        for rel in ("harness/lib_h2/src/lib.rs", "harness/bin_h2/src/main.rs"):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertGreaterEqual(len(licenses), 50)
        for pkg, lic in licenses.items():
            self.assertNotEqual(lic, "UNKNOWN", pkg)
            self.assertNotIn("GPL", lic, pkg)
        self.assertEqual(self.doc["window_count"], 105)
        self.assertEqual(self.doc["total_bytes"], 34885)
        self.assertEqual(self.doc["raw_equal_bytes"], 29614)
        self.assertEqual(self.doc["tls_relaxed_windows"], 8)
        self.assertEqual(self.doc["location_proven_windows"], 55)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertNotIn("hl_i3929_h2_", r["source_symbol"])

    def test_reviewed_replays_are_pinned_and_extent_specific(self):
        wi = ROOT / "research/work-items"
        counts = []
        for rel in self.mod.REVIEWED_REPLAYS:
            path = wi / rel
            raw = path.read_bytes()
            with self.subTest(packet=rel):
                accepted = self.mod.reviewed_replay_rows(path, raw, self.doc["records"])
                counts.append(len(accepted))
                self.assertTrue(accepted)
                self.assertFalse(self.mod.reviewed_replay_rows(
                    wi / "unrelated/records.json", raw, self.doc["records"]))
                # Any evidence drift keeps the packet occupied, including fields
                # outside the target extent that establish source provenance.
                proof = json.loads(raw)
                bad = copy.deepcopy(proof)
                bad["target_sha256"] = "0" * 64
                self.assertFalse(self.mod.reviewed_replay_rows(
                    path, json.dumps(bad).encode(), self.doc["records"]))
                for field, value in (("start", 0), ("end", 0),
                                     ("source_body_sha256", "0" * 64),
                                     ("dependency", "first-party")):
                    bad = copy.deepcopy(proof)
                    bad["records"][0][field] = value
                    self.assertFalse(self.mod.reviewed_replay_rows(
                        path, json.dumps(bad).encode(), self.doc["records"]))
                for field in ("start", "end", "target_body_sha256", "id"):
                    altered = copy.deepcopy(self.doc["records"])
                    for r in altered:
                        r[field] = 0 if field in ("start", "end") else "wrong"
                    remaining = self.mod.reviewed_replay_rows(path, raw, altered)
                    # The independent RPC record has no ID; extent and digest
                    # binding remain mandatory for it, as for the Tokio rows.
                    if field != "id" or "tokio" in rel:
                        self.assertFalse(remaining)
                for start, end, digest in accepted:
                    self.assertEqual(self.fde_by_start[start], end)
                    off = self.text["offset"] + start - self.text["address"]
                    target = self.target[off:off + end - start]
                    self.assertEqual(hashlib.sha256(target).hexdigest(), digest)
                    row = next(r for r in proof["records"] if r["start"] == start)
                    if "builds" in row:
                        packed = (path.parent / "linked-code.bin").read_bytes()
                        self.assertEqual(hashlib.sha256(packed).hexdigest(), proof["code_sha256"])
                        body = packed[row["offset"]:row["offset"] + end - start]
                        self.assertEqual(body, target)
                    else:
                        packed = (path.parent / "bodies.bin").read_bytes()
                        body = packed[row["source_offset"]:row["source_offset"] + end - start]
                        self.assertEqual(hashlib.sha256(body).hexdigest(), row["source_body_sha256"])
                        self.assertEqual(byte_progress.compare(body, target, row["relocations"]),
                                         row["comparison"])
                        altered = bytes([body[0] ^ 1]) + body[1:]
                        with self.assertRaisesRegex(ValueError, "Unequal/empty comparison extent"):
                            byte_progress.compare(body[:-1], target, row["relocations"])
                        for candidate, rels in ((altered, row["relocations"]),
                                                (body, row["relocations"][1:])):
                            self.assertFalse(byte_progress.compare(
                                candidate, target, rels)["relocation_qualified"])
        self.assertEqual(counts, [1, 12, 25, 12, 6, 1])

    def test_negative_controls_rejected(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN15hl_i3929_h2_lib12exercise_all17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN4http6header3map18HeaderMap$LT$T$GT$15try_reserve_one17h1d9953509c7dc4bfE"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(self.mod.is_first_party_location("z_vendor/http-0.2.12/src/header/map.rs:2972"))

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
