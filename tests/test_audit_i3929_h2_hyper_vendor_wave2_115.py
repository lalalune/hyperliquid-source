"""Verification, staged registry check, and negative controls for RE-002-i3929-h2-hyper-vendor-wave2."""
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-h2-hyper-vendor-wave2"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_hhw2_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class H2HyperVendorWave2Census115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = TARGET.read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-h2-hyper-vendor-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/w_h1416/Cargo.lock', 'harness/w_h1416/Cargo.toml', 'harness/w_h1416/bin_h/Cargo.toml', 'harness/w_h1416/bin_h/src/main.rs', 'harness/w_h1416/lib_h/Cargo.toml', 'harness/w_h1416/lib_h/src/lib.rs', 'harness/w_h1429/Cargo.lock', 'harness/w_h1429/Cargo.toml', 'harness/w_h1429/bin_e/Cargo.toml', 'harness/w_h1429/bin_e/src/main.rs', 'harness/w_h1429/bin_ext/Cargo.toml', 'harness/w_h1429/bin_ext/src/main.rs', 'harness/w_h1429/bin_h2p/Cargo.toml', 'harness/w_h1429/bin_h2p/src/main.rs', 'harness/w_h1429/lib_e/Cargo.toml', 'harness/w_h1429/lib_e/src/lib.rs', 'harness/w_h1432/Cargo.lock', 'harness/w_h1432/Cargo.toml', 'harness/w_h1432/src/main.rs', 'licenses.json', 'offline.log'])
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 25)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        rs_files = sorted((PACKET / "harness").rglob("*.rs"))
        self.assertEqual(len(rs_files), 7)
        for p in rs_files:
            src = p.read_text()
            self.assertIn("#![forbid(unsafe_code)]", src, str(p))
            self.assertNotIn("unsafe ", src, str(p))
        for lock_p in sorted((PACKET / "harness").rglob("Cargo.lock")):
            self.assertNotIn("signal-hook-registry", lock_p.read_text(), str(lock_p))
        lic_doc = json.loads((PACKET / "licenses.json").read_text())
        self.assertEqual(lic_doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(len(lic_doc["crates"]), 85)
        for row in lic_doc["crates"]:
            self.assertNotIn("GPL", row["license"].upper())
            self.assertNotEqual(row["license"], "UNKNOWN")
        self.assertEqual(self.doc["window_count"], 21)
        self.assertEqual(self.doc["total_bytes"], 27682)
        self.assertEqual(self.doc["raw_equal_bytes"], 24850)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertNotIn("hl_i3929_hhw2_", r["source_symbol"])
            self.assertFalse(r["source_symbol"].startswith(("_ZN4core", "_ZN5alloc", "_ZN3std")))

    def test_staged_registry_and_negative_controls(self):
        # 1. Staged post-promotion-safe component-scoped byte_progress.load_coverage check
        bw = byte_progress.load_registry(ROOT)
        existing_ids = {w["id"] for w in bw["windows"] if w.get("target") == "node115"}
        existing_extents = {(w["start"], w["end"]) for w in bw["windows"] if w.get("target") == "node115"}
        base_windows = [w for w in bw["windows"] if w.get("component") == "foundation"]
        staged_windows = list(base_windows)
        added_windows = 0
        added_bytes = 0
        ev_rel = "research/work-items/RE-002-i3929-h2-hyper-vendor-wave2/census.json"
        bodies_rel = "research/work-items/RE-002-i3929-h2-hyper-vendor-wave2/bodies.bin"
        for idx, r in enumerate(self.doc["records"]):
            if r["id"] in existing_ids or (r["start"], r["end"]) in existing_extents:
                continue
            staged_windows.append({
                "id": r["id"],
                "label": f"foundation {r['id']} ({r['start']:#x})",
                "component": r["component"],
                "dependency": r["dependency"],
                "dependency_identity": r["dependency_identity"],
                "target": "node115",
                "start": r["start"],
                "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {
                    "path": bodies_rel,
                    "encoding": "binary",
                    "offset": r["source_offset"],
                    "length": r["source_body_len"],
                    "body_sha256": r["source_body_sha256"],
                },
                "source_kind": r["source_kind"],
                "boundary_basis": "Complete node #115 .eh_frame .text FDE matched by rustc 1.95.0 clean-room rebuild (RE-002-i3929-h2-hyper-vendor-wave2)",
                "evidence": ev_rel,
                "relocations": {
                    "path": ev_rel,
                    "pointer": ["records", idx, "relocations"],
                },
            })
            added_windows += 1
            added_bytes += r["bytes"]
        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_dir) as td:
            base_doc = dict(bw)
            base_doc.pop("shards", None)
            base_doc["windows"] = base_windows
            base_path = Path(td) / "base.json"
            base_path.write_text(json.dumps(base_doc))
            staged_doc = dict(bw)
            staged_doc.pop("shards", None)
            staged_ev = dict(bw["evidence_sha256"])
            staged_ev[ev_rel] = hashlib.sha256((PACKET / "census.json").read_bytes()).hexdigest()
            staged_ev[bodies_rel] = hashlib.sha256(self.bodies).hexdigest()
            staged_doc["evidence_sha256"] = staged_ev
            staged_doc["windows"] = staged_windows
            staged_path = Path(td) / "staged.json"
            staged_path.write_text(json.dumps(staged_doc))
            # Coverage also loads the shared data registry, including non-foundation owners.
            comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
            base_cov = byte_progress.load_coverage(ROOT, base_path, comps)
            staged_cov = byte_progress.load_coverage(ROOT, staged_path, comps)
            b_n = base_cov["totals"]["node115"]
            s_n = staged_cov["totals"]["node115"]
            self.assertEqual(s_n["windows"] - b_n["windows"], added_windows)
            self.assertEqual(s_n["bytes"] - b_n["bytes"], added_bytes)

        # 2. Classifier & Location negative controls
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN19hl_i3929_hhw2_lib1612exercise_all17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN3std6thread5local8LocalKey4with17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN2h25codec12framed_write16Encoder$LT$B$GT$6buffer17h0000000000000000E"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(self.mod.is_first_party_location("z_vendor/h2/src/proto/streams/streams.rs:100"))
        self.assertFalse(self.mod.is_first_party_location("z_forks/hyper-fork/src/proto/h1/conn.rs:100"))

        # 3. Byte corruption, +1B VA shift, and poisoned Location controls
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
        shifted_tgt = self.target[t_off + (s + 1 - t_va):t_off + (e + 1 - t_va)]
        self.assertFalse(byte_progress.compare(body, shifted_tgt, r["relocations"])["relocation_qualified"])
        poisoned_loc = dict(self.loc_by_va)
        for rel in r["relocations"]:
            if rel.get("kind", rel.get("type")) == 2:
                disp = struct.unpack_from("<i", self.target, t_off + (s - t_va) + rel["offset"])[0]
                tva = s + rel["offset"] + disp - rel["addend"]
                if tva in poisoned_loc:
                    poisoned_loc[tva] = "/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"
                    break
        self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned_loc, s, r["relocations"]))


if __name__ == "__main__":
    unittest.main()
