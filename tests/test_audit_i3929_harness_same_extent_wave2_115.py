"""Verification and negative controls for RE-002-i3929-harness-same-extent-wave2 (node #115, Refs #3929)."""
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-i3929-harness-same-extent-wave2"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_hse2_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HarnessSameExtentWave2115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()

    def test_verify_and_manifest(self):
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-harness-same-extent-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'offline.log'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        names = {rel for _, rel in entries}
        for rel in ("README.md", "census.py", "census.json", "bodies.bin", "licenses.json", "offline.log"):
            self.assertIn(rel, names)
        for digest, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), digest, rel)

    def test_counts_match_log(self):
        d = self.doc
        self.assertEqual((d["window_count"], d["total_bytes"]), (625, 180983))
        self.assertEqual((d["relocation_qualified_windows"], d["relocation_qualified_bytes"]), (195, 47984))
        self.assertEqual((d["raw_equal_windows"], d["raw_equal_bytes"]), (0, 154658))
        log = (PACKET / "offline.log").read_text()
        self.assertIn("VERIFIED: 625 same-extent windows, 180,983 B, 195 relocation-qualified, 154,658 raw-equal B", log)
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
        self.assertEqual(checked, 50)

    def test_staged_load_coverage(self):
        delta = self.mod.build_delta(self.doc["records"], _sha(self.bodies), _sha((PACKET / "census.json").read_bytes()))
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prefix = self.mod.WINDOW_PREFIX
        bw["windows"] = [w for w in bw["windows"] if not w["id"].startswith(prefix)] + delta["windows"]
        bw["evidence_sha256"].update(delta["evidence_sha256"])
        # A later packet may match an extent that this census left unmatched; its row then replaces the candidate.
        owned = {w["start"] for w in byte_progress.load_registry(ROOT)["windows"] if not w["id"].startswith(prefix)}
        superseded = [r for r in self.doc["records"] if r["start"] in owned]
        self.assertFalse([r["id"] for r in superseded if r["relocation_qualified"]])
        starts = {r["start"] for r in superseded}
        bw["windows"] = [w for w in bw["windows"] if not (w["id"].startswith(prefix) and w["start"] in starts)]
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=ROOT / "work", suffix=".json", mode="w", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(bw, tmp)
        try:
            cov = byte_progress.load_coverage(ROOT, tmp_path.relative_to(ROOT).as_posix(), components)
        finally:
            tmp_path.unlink(missing_ok=True)
        rows = [r for r in cov["windows"] if r["id"].startswith(prefix)]
        self.assertEqual(len(rows), 625 - len(superseded))
        self.assertEqual(sum(r["relocation_qualified"] for r in rows), 195)
        self.assertEqual(sum(r["bytes"] for r in rows), 180983 - sum(r["bytes"] for r in superseded))


if __name__ == "__main__":
    unittest.main()
