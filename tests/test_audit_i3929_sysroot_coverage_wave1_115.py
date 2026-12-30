"""Verification, staged registry check, and negative controls for RE-002-i3929-sysroot-coverage-wave1."""
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-sysroot-coverage-wave1"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_sw1_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SysrootCoverageWave1Census115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = TARGET.read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-sysroot-coverage-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_sw1/Cargo.toml', 'harness/bin_sw1/src/main.rs', 'harness/lib_sw1/Cargo.toml', 'harness/lib_sw1/src/lib.rs', 'licenses.json'])
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 11)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        rs_files = sorted((PACKET / "harness").rglob("*.rs"))
        self.assertEqual(len(rs_files), 2)
        for p in rs_files:
            src = p.read_text()
            self.assertIn("#![forbid(unsafe_code)]", src, str(p))
            self.assertNotIn("unsafe ", src, str(p))
        lock_text = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("signal-hook-registry", lock_text)
        lic_doc = json.loads((PACKET / "licenses.json").read_text())
        self.assertEqual(lic_doc["target_sha256"], TARGET_SHA256)
        for row in lic_doc["crates"]:
            self.assertNotIn("GPL", row["license"])
        self.assertEqual(self.doc["window_count"], 36)
        self.assertEqual(self.doc["total_bytes"], 6214)
        self.assertEqual(self.doc["raw_equal_bytes"], 5949)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        for r in self.doc["records"]:
            self.assertIn(r["dependency"], ("rust-core", "rust-alloc", "rust-std"))
            self.assertEqual(r["component"], "foundation")
            self.assertEqual(r["source_kind"], "sysroot-crate rebuild")
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertNotIn("hl_i3929_sw1_", r["source_symbol"])

    def test_staged_registry_and_negative_controls(self):
        # 1. Staged post-promotion-safe component-scoped byte_progress.load_coverage check
        bw = byte_progress.load_registry(ROOT)
        existing_ids = {w["id"] for w in bw["windows"] if w.get("target") == "node115"}
        existing_extents = {(w["start"], w["end"]) for w in bw["windows"] if w.get("target") == "node115"}
        base_windows = [w for w in bw["windows"] if w.get("component") == "foundation"]
        staged_windows = list(base_windows)
        added_windows = 0
        added_bytes = 0
        ev_rel = "research/work-items/RE-002-i3929-sysroot-coverage-wave1/census.json"
        bodies_rel = "research/work-items/RE-002-i3929-sysroot-coverage-wave1/bodies.bin"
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
                "boundary_basis": "Complete node #115 .eh_frame .text FDE matched by rustc 1.95.0 clean-room sysroot rebuild (RE-002-i3929-sysroot-coverage-wave1)",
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
        self.assertIsNone(self.mod.classify_symbol("_ZN16hl_i3929_sw1_lib7run_all17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN5tokio7runtime4task7harness7Harness4poll17h0000000000000000E"))
        self.assertEqual(
            self.mod.classify_symbol("_ZN4core3fmt8builders8DebugMap7entries17h0000000000000000E")[0],
            "rust-core",
        )
        self.assertEqual(
            self.mod.classify_symbol("_ZN5alloc11collections5btree3set21BTreeSet10difference17h0000000000000000E")[0],
            "rust-alloc",
        )
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/lib.rs:10"))
        self.assertFalse(self.mod.is_first_party_location("/rustc/59807616e/library/alloc/src/collections/btree/set.rs:42"))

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
        rel2 = next(rel for rel in r["relocations"] if rel["kind"] == 2)
        disp = struct.unpack_from("<i", self.target, t_off + (s - t_va) + rel2["offset"])[0]
        target_va = s + rel2["offset"] + disp - rel2["addend"]
        poisoned_locs = dict(self.loc_by_va)
        poisoned_locs[target_va] = "/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:1"
        self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned_locs, s, r["relocations"]))


if __name__ == "__main__":
    unittest.main()
