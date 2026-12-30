"""Verification and negative controls for RE-002-i3929-hyper-itoa-census (node #115, Refs #3929)."""
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-i3929-hyper-itoa-census"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_hitoa_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HyperItoaCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-hyper-itoa-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness-h1/Cargo.lock', 'harness-h1/Cargo.toml', 'harness-h1/src/lib.rs', 'harness-h1/src/main.rs', 'harness-hf/Cargo.lock', 'harness-hf/Cargo.toml', 'harness-hf/src/lib.rs', 'harness-hf/src/main.rs', 'nonreloc_diff.py', 'offline.log'])
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        names = {rel for _, rel in entries}
        for rel in ("README.md", "census.py", "census.json", "bodies.bin", "nonreloc_diff.py", "offline.log"):
            self.assertIn(rel, names)
        for digest, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), digest, rel)

    def test_counts_match_log(self):
        d = self.doc
        self.assertEqual((d["window_count"], d["total_bytes"]), (7, 23177))
        self.assertEqual((d["relocation_qualified_windows"], d["relocation_qualified_bytes"]), (6, 11093))
        self.assertEqual((d["raw_equal_windows"], d["raw_equal_bytes"]), (0, 21440))
        log = (PACKET / "offline.log").read_text()
        self.assertIn("VERIFIED: 7 same-extent windows, 23,177 B, 6 relocation-qualified, 21,440 raw-equal B", log)
        self.assertIn("overlaps_rc=0", log)
        for r in d["records"]:
            self.assertLess(r["end"], 0x3C04E80)
            self.assertEqual(r["component"], "foundation")
            self.assertIn(r["dependency"], ("vendored-crates", "rust-core", "rust-alloc", "rust-std"))
            self.assertTrue((ROOT / r["harness"] / "Cargo.lock").is_file(), r["harness"])
            self.assertTrue(r["mnemonic_sequence_equal"] or r["selection_ratio"] >= 0.9)
            self.assertFalse(r["source_symbol"].startswith("_ZN11hl_"))

    def test_workspace_members_excluded(self):
        members = {b["label"]: set(b["workspace_members"]) for b in self.doc["builds"]}
        self.assertTrue(all(members.values()))
        for r in self.doc["records"]:
            self.assertNotIn(r["crate"], members[r["source_build"]], r["id"])

    def test_classifier_negative_controls(self):
        c = self.mod.classify_symbol
        self.assertIsNone(c("_ZN11hl_h2_probe4main17h0000000000000000E"))
        self.assertIsNone(c("main"))
        self.assertEqual(c("_ZN4core3ptr49drop_in_place$LT$http..header..map..HeaderMap$GT$17h0000000000000000E"),
                         ("vendored-crates", "http"))
        self.assertEqual(c("_ZN2h25proto7streams4recv17h0000000000000000E"), ("vendored-crates", "h2"))
        self.assertEqual(c("_ZN4core3fmt5write17h0000000000000000E"), ("rust-core", "core"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/z_vendor/h2/src/codec/mod.rs:1"))

    def test_itoa_pin_and_exclusions(self):
        for h in ("harness-h1", "harness-hf"):
            lock = (PACKET / h / "Cargo.lock").read_text()
            self.assertIn('name = "itoa"\nversion = "1.0.11"', lock)
            self.assertNotIn('name = "itoa"\nversion = "1.0.19"', lock)
        starts = {r["start"] for r in self.doc["records"]}
        self.assertNotIn(0x29AF3F0, starts)
        self.assertIn(0x29AF3F0, self.mod.EXCLUDED_TARGETS)
        self.assertEqual(self.doc["stats"]["rejected_different_literal_or_callee"], 1)
        by = {r["start"]: r for r in self.doc["records"]}
        self.assertTrue(by[0x2E5A640]["relocation_qualified"])
        self.assertEqual(by[0x2E5A640]["bytes"], 8984)
        enc = by[0x2E5EF30]
        self.assertFalse(enc["relocation_qualified"])
        self.assertTrue(enc["mnemonic_sequence_equal"])
        log = (PACKET / "offline.log").read_text()
        self.assertIn("UNMATCHED node115-i3929-hitoa-2e5ef30 12084 B non-relocation differing instructions: 4", log)
        self.assertIn("12106 ", log)
        self.assertIn("9006 ", log)

    def test_flipped_byte_breaks_qualified_window(self):
        text = next(s for s in self.mod.sections(self.target) if s["name"] == ".text")
        t_va, t_off = text["address"], text["offset"]
        checked = 0
        for r in self.doc["records"]:
            if not r["relocation_qualified"]:
                continue
            body = self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]]
            tgt = self.target[t_off + r["start"] - t_va:t_off + r["end"] - t_va]
            masked = set()
            for rel in r["relocations"]:
                masked.update(range(max(0, rel["offset"] - 4), rel["offset"] + 12))
            i = next(k for k in range(len(body)) if k not in masked)
            bad = bytearray(body)
            bad[i] ^= 1
            self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"])
            checked += 1
            if checked >= 50:
                break
        self.assertEqual(checked, min(50, self.doc["relocation_qualified_windows"]))

    def test_staged_load_coverage(self):
        superseded = self.mod.superseded_starts(self.doc["records"])
        records = [r for r in self.doc["records"] if r["start"] not in superseded]
        self.assertIn(0x2E5EF30, superseded)  # replaced by an equal body, RE-002-i11389-typeid-rebuilt-rows
        delta = self.mod.build_delta(records, _sha(self.bodies), _sha((PACKET / "census.json").read_bytes()))
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prefix = self.mod.WINDOW_PREFIX
        bw["windows"] = [w for w in bw["windows"] if not w["id"].startswith(prefix)] + delta["windows"]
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
        # 6 rows, 11,093 B as long as only the row at 0x2e5ef30 is superseded; it was the only unequal one
        self.assertEqual({r["id"] for r in rows}, {r["id"] for r in records})
        self.assertTrue(all(r["relocation_qualified"] for r in rows))
        self.assertEqual(sum(r["bytes"] for r in rows), sum(r["bytes"] for r in records))
        print("staged:", len(rows), "rows", sum(r["bytes"] for r in rows), "bytes", len(superseded), "superseded")


if __name__ == "__main__":
    unittest.main()
