"""Verification and negative controls for RE-002-i3929-hashbrown-indexmap-tls-census."""
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-hashbrown-indexmap-tls-census"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_hi_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HashbrownIndexmapTlsCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-hashbrown-indexmap-tls-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_hi/Cargo.toml', 'harness/bin_hi/src/main.rs', 'harness/lib_hi/Cargo.toml', 'harness/lib_hi/src/lib.rs', 'licenses.json', 'offline.log'])
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 10)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        for rel in ("harness/lib_hi/src/lib.rs", "harness/bin_hi/src/main.rs"):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertGreaterEqual(len(licenses), 20)
        for pkg, lic in licenses.items():
            self.assertNotEqual(lic, "UNKNOWN", pkg)
            self.assertNotIn("GPL", lic, pkg)
        self.assertEqual(self.doc["window_count"], 24)
        self.assertEqual(self.doc["total_bytes"], 5341)
        self.assertEqual(self.doc["raw_equal_bytes"], 5007)
        self.assertEqual(self.doc["location_proven_windows"], 10)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertIsNotNone(self.mod.classify_symbol(r["source_symbol"]))

    def test_negative_controls_rejected(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN15hl_i3929_hi_lib12exercise_all17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN9hashbrown3raw13RawTableInner14reserve_rehash17h0000000000000000E"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(self.mod.is_first_party_location("z_vendor/hashbrown-0.15.2/src/raw/mod.rs:1252"))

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
