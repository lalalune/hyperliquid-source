"""Verification and negative controls for RE-002-i3929-tokio-rayon-crossbeam-wave2-census."""
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-tokio-rayon-crossbeam-wave2-census"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_tr2_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TokioRayonCrossbeamWave2Census115Tests(unittest.TestCase):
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
        self.assertEqual({rel for _, rel in entries}, {'README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'offline.log', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/lib_tr2/Cargo.toml', 'harness/lib_tr2/src/lib.rs', 'harness/bin_tr2/Cargo.toml', 'harness/bin_tr2/src/main.rs'})
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        for rel in ("harness/lib_tr2/src/lib.rs", "harness/bin_tr2/src/main.rs"):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertEqual(set(licenses), {'cc 1.13.0', 'crossbeam-deque 0.8.5', 'crossbeam-epoch 0.9.21', 'crossbeam-utils 0.8.23', 'either 1.19.0', 'find-msvc-tools 0.1.17', 'libc 0.2.191', 'pin-project-lite 0.2.19', 'rayon 1.10.0', 'rayon-core 1.12.1', 'shlex 2.0.1', 'tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7', 'tikv-jemallocator 0.6.0', 'tokio 1.53.1'})
        for pkg, lic in licenses.items():
            self.assertNotEqual(lic, "UNKNOWN", pkg)
            self.assertNotIn("GPL", lic, pkg)
        self.assertEqual(self.doc["window_count"], 58)
        self.assertEqual(self.doc["total_bytes"], 32866)
        self.assertEqual(self.doc["raw_equal_bytes"], 29405)
        self.assertEqual(self.doc["tls_relaxed_windows"], 33)
        self.assertEqual(self.doc["location_proven_windows"], 51)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertIsNotNone(self.mod.classify_symbol(r["source_symbol"]))

    def test_negative_controls_rejected(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN16hl_i3929_tr2_lib12exercise_all17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN10rayon_core8registry9in_worker17h080ef28bb8979b9bE"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(self.mod.is_first_party_location("z_vendor/rayon-core/src/job.rs:230"))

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
