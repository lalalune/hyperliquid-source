"""Verification and negative controls for RE-002-i3929-harness-same-extent-census (node #115, Refs #3929)."""
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-i3929-harness-same-extent-census"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from packet_files import previous as step_back  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_hse_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HarnessSameExtentCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-harness-same-extent-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'maintenance-replay/README.md', 'maintenance-replay/after.log', 'maintenance-replay/before.log', 'maintenance-replay/target.log', 'offline.log', 'peer-comparisons.tsv', 'rematch-replay/README.md', 'rematch-replay/after.log', 'rematch-replay/before.log'])
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        names = {rel for _, rel in entries}
        for rel in ("README.md", "census.py", "census.json", "bodies.bin", "licenses.json", "offline.log"):
            self.assertIn(rel, names)
        for digest, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), digest, rel)

    def test_named_peer_evidence_preserves_failed_candidates(self):
        registry = byte_progress.load_registry(ROOT)
        text = next(s for s in self.mod.sections(self.target) if s["name"] == ".text")

        def unwrap(w):
            # Exercise the same historical owner that reviewed_peers checks.
            # The five linked Storage replacements sit above that row, in
            # four cases with a foundation placement in between.
            while "prior_candidate" in w:
                if "relocations-wave" in w.get("evidence", ""):
                    w = w["prior_candidate"]
                elif w.get("relocations") is None:
                    self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
                    w = step_back(w)
                else:
                    break
            return w

        def replay():
            return self.mod.reviewed_peers(registry, self.doc, self.bodies, self.target, text)

        checked = replay()
        # Some replacements share a compiler digest. The exact owner, its
        # original failed candidate and the relocation row still matter.
        changed = {0x24297A0, 0x2775CA0, 0x2DD9F30, 0x2DDEB00, 0x3016040,
                   0x18A86D0, 0x2310540, 0x26B5BA0, 0x27839F0, 0x29F2DC0, 0x2AC26C0,
                   0x2DE7590, 0x2DF04A0, 0x2DF1BD0, 0x2E02260, 0x36D25D0, 0x38EFCA0}
        for owner in (unwrap(w) for w in registry["windows"] if w["start"] in changed):
            for record in (owner, owner["prior_candidate"]):
                record["source"]["offset"] += 1
                with self.assertRaises(AssertionError):
                    replay()
                record["source"]["offset"] -= 1
            pointer = owner["relocations"]["pointer"]
            slot = pointer[1]
            other = 223 if slot >= 223 else 7
            pointer[1] = other if slot != other else other + 1
            with self.assertRaises(AssertionError):
                replay()
            pointer[1] = slot

        for address, slot in ((0x2689D40, 0), (0x38A8670, 1)):
            owner, = [unwrap(w) for w in registry["windows"] if w["start"] == address]
            previous = owner["prior_candidate"]
            self.assertNotEqual(previous["source"]["body_sha256"], owner["source"]["body_sha256"])
            for record in (owner, previous):
                record["source"]["offset"] += 1
                with self.assertRaises(AssertionError):
                    replay()
                record["source"]["offset"] -= 1
            pointer = owner["relocations"]["pointer"]
            pointer[1] = 1 - slot
            with self.assertRaises(AssertionError):
                replay()
            pointer[1] = slot
        maintenance = PACKET.parent / "RE-009-node115-abci-maintenance-thread/compiled.json"
        hyper = PACKET.parent / "RE-002-node115-hashbrown-hyper-upgrades/prior-comparisons.json"
        comparisons = [checked.pop((hyper, i)) for i in range(39)]
        maint = {i: row for (path, i), row in checked.items() if path == maintenance}
        self.assertEqual(len(checked), 31 + len(maint))
        self.assertEqual(sum(r["prior_sha256"] != r["compiler_sha256"] for r in comparisons), 19)
        first = comparisons[0]
        active = unwrap(next(w for w in registry["windows"] if w["id"] == first["id"]))
        active["source"]["body_sha256"] = first["linked_sha256"]
        with self.assertRaises(AssertionError):
            replay()
        active["source"]["body_sha256"] = first["compiler_sha256"]
        self.assertLessEqual({row["start"] for row in maint.values()}, {0x2DEFF30, 0x2DF41C0})
        for row in maint.values():
            self.assertEqual(row["end"], row["start"] + 126)
            self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 98)
            self.assertEqual(row["comparison"]["raw_equal_bytes"], 102)
            self.assertFalse(row["comparison"]["raw_equal"])
        owner, = [unwrap(w) for w in registry["windows"] if w["id"] == "node115-i3929-hse-2deff30"]
        if maint:
            owner["source"]["offset"] += 1
            with self.assertRaises(AssertionError):
                replay()
            owner["source"]["offset"] -= 1
        path = maintenance.relative_to(ROOT).as_posix()
        pin = registry["evidence_sha256"][path]
        registry["evidence_sha256"][path] = "0" * 64
        with self.assertRaises(AssertionError):
            replay()
        registry["evidence_sha256"][path] = pin
        original = {r["start"]: r for r in self.doc["records"]}
        changed = [r for r in checked.values() if r["source_body_sha256"] != original[r["start"]]["source_body_sha256"]]
        self.assertEqual((len(changed), len({r["start"] for r in changed})), (23, 20))
        self.assertTrue(all(not original[r["start"]]["relocation_qualified"] for r in changed))
        owner, = [unwrap(w) for w in registry["windows"] if w["id"] == "node115-i3929-hse-176bce0"]
        owner["source"]["body_sha256"] = "0" * 64
        with self.assertRaises(AssertionError):
            replay()
        owner["source"]["body_sha256"] = original[owner["start"]]["source_body_sha256"]
        path = "research/work-items/RE-002-node115-deps-wave-alloy-serde/bodies.bin"
        registry["evidence_sha256"][path] = "0" * 64
        with self.assertRaises(AssertionError):
            replay()

    def test_counts_match_log(self):
        d = self.doc
        self.assertEqual((d["window_count"], d["total_bytes"]), (1482, 370491))
        self.assertEqual((d["relocation_qualified_windows"], d["relocation_qualified_bytes"]), (1014, 235626))
        self.assertEqual((d["raw_equal_windows"], d["raw_equal_bytes"]), (1, 321020))
        log = (PACKET / "offline.log").read_text()
        self.assertIn("VERIFIED: 1482 same-extent windows, 370,491 B, 1014 relocation-qualified, 321,020 raw-equal B", log)
        self.assertIn("overlaps_rc=0", log)
        for r in d["records"]:
            self.assertLess(r["end"], 0x3C04E80)
            self.assertEqual(r["component"], "foundation")
            self.assertIn(r["dependency"], ("vendored-crates", "rust-core", "rust-alloc", "rust-std"))
            self.assertTrue((ROOT / r["harness"] / "Cargo.lock").is_file(), r["harness"])
            self.assertTrue(r["mnemonic_sequence_equal"] or r["selection_ratio"] >= 0.9)
            self.assertFalse(r["source_symbol"].startswith("_ZN11hl_"))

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
        bw = byte_progress.load_registry(ROOT)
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
        self.assertEqual(len(rows), 1482 - len(superseded))
        self.assertEqual(sum(r["relocation_qualified"] for r in rows), 1014)
        self.assertEqual(sum(r["bytes"] for r in rows), 370491 - sum(r["bytes"] for r in superseded))


if __name__ == "__main__":
    unittest.main()
