"""RE-010 #3924: 0-diff clean-room match for liquidation group selectors 0x523f7f0 & 0x523ff20."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-group-reloads-match"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_registry as ur  # noqa: E402

spec = importlib.util.spec_from_file_location("group_reloads_match_verify", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class ActionDispatchGroupReloadsMatch115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.blob, cls.doc = v.check_stored(cls.image, check_registry=True)

    def test_both_selectors_zero_non_reloc_diffs(self):
        self.assertEqual(len(self.blob), 3658)
        self.assertEqual(len(self.doc["records"]), 2)
        for rec, va in zip(self.doc["records"], (0x523f7f0, 0x523ff20)):
            self.assertEqual(rec["start"], va)
            self.assertEqual(rec["end"], va + 1829)
            self.assertEqual(rec["size"], 1829)
            self.assertEqual(rec["relocation_bytes"], 64)
            self.assertEqual(rec["non_relocation_bytes"], 1765)
            self.assertEqual(rec["equal_non_relocation_bytes"], 1765)
            self.assertEqual(rec["raw_equal_bytes"], 1769)
            self.assertEqual(rec["non_relocation_difference_offsets"], [])
            self.assertEqual(rec["reload_window_hex"], "488b442428488b4c2430")
            self.assertEqual(rec["placed_sha256"], rec["target_body_sha256"])
            self.assertEqual(rec["capstone_insns"], 434)
            self.assertEqual(len(rec["relocations"]), 16)

            raw = self.blob[rec["offset"] : rec["offset"] + 1829]
            for rel in rec["relocations"]:
                self.assertEqual(raw[rel["offset"] : rel["offset"] + 4], bytes(4))
            tgt = self.image.body(va, 1829)
            cmp_res = bp.compare(raw, tgt, rec["relocations"])
            self.assertTrue(cmp_res["relocation_qualified"])
            self.assertEqual(cmp_res["non_relocation_difference_offsets"], [])
            self.assertEqual(cmp_res["equal_non_relocation_bytes"], 1765)

    def test_unwind_parity_and_registry_validation(self):
        for rec in self.doc["records"]:
            u = rec["unwind"]
            self.assertEqual(u["result"], "equal")
            self.assertEqual(u["record"], "5766d156175d829b")
            self.assertEqual(u["fde_bytes"], 84)
            self.assertEqual(u["lsda_bytes"], 61)
            self.assertEqual(u["call_sites"], 9)
            reg_u = {k: u[k] for k in ("result", "record", "fde_bytes", "lsda_bytes", "evidence")}
            self.assertTrue(ur.validate_unwind_record(reg_u, rec["start"], self.image))

    def test_registry_supersede_prior_candidate_and_zero_overlaps(self):
        shard = bp.loads_evidence((ROOT / v.SHARD_REL).read_text())
        index = bp.loads_evidence((ROOT / v.INDEX_REL).read_text())
        pinned = index["evidence_sha256"]
        self.assertEqual(pinned[f"{v.PACKET_REL}/bodies.bin"], sha256((PACKET / "bodies.bin").read_bytes()).hexdigest())
        self.assertEqual(pinned[f"{v.PACKET_REL}/records.json"], sha256((PACKET / "records.json").read_bytes()).hexdigest())
        self.assertEqual(pinned[v.SHARD_REL], sha256((ROOT / v.SHARD_REL).read_bytes()).hexdigest())

        for idx, va in enumerate((0x523f7f0, 0x523ff20)):
            w, = [row for row in shard["windows"] if row["start"] == va]
            self.assertEqual(w["source_kind"], "first-party clean-room rebuild")
            self.assertEqual(w["source"]["path"], f"{v.PACKET_REL}/bodies.bin")
            self.assertEqual(w["relocations"]["pointer"], ["records", idx, "relocations"])
            self.assertEqual(w["unwind"]["result"], "equal")
            self.assertIn("prior_candidate", w)
            self.assertEqual(w["prior_candidate"]["source"]["path"], f"{v.PRIOR_REL}/objects.bin")

        # Zero overlaps against all shards in research/byte-windows/.
        intervals = []
        for p in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(p.read_bytes()).get("windows", []):
                if w.get("target", "node115") == "node115":
                    intervals.append((w["start"], w["end"], p.name, w["id"]))
        intervals.sort()
        for i in range(len(intervals) - 1):
            s1, e1, f1, id1 = intervals[i]
            s2, _, f2, id2 = intervals[i + 1]
            if s1 in (0x523f7f0, 0x523ff20) or s2 in (0x523f7f0, 0x523ff20):
                self.assertGreaterEqual(s2, e1, f"overlap: {id1} ({f1}) vs {id2} ({f2})")

    def test_manifest_covers_every_packet_file(self):
        manifest_lines = [
            ln.strip() for ln in (PACKET / "MANIFEST.sha256").read_text().splitlines() if ln.strip()
        ]
        entries = {}
        for ln in manifest_lines:
            digest_hex, name = ln.split("  ", 1)
            entries[name] = digest_hex
        disk_files = sorted(p.name for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
        self.assertEqual(sorted(entries), disk_files)
        for name, expected in entries.items():
            actual = sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"manifest digest mismatch for {name}")

    def test_negative_corruption_controls(self):
        self.assertEqual(v.run_self_test(self.image), 15)

    def test_committed_evidence_text_clean(self):
        spec_cet = importlib.util.spec_from_file_location(
            "committed_evidence_text", ROOT / "tests/test_committed_evidence_text.py"
        )
        cet = importlib.util.module_from_spec(spec_cet)
        spec_cet.loader.exec_module(cet)
        touched = [
            f"{v.PACKET_REL}/README.md",
            f"{v.PACKET_REL}/records.json",
            f"{v.PACKET_REL}/offline.log",
            f"{v.PACKET_REL}/MANIFEST.sha256",
            v.SHARD_REL,
            v.INDEX_REL,
        ]
        for rel in touched:
            path, fault = cet.examine(rel)
            self.assertIsNone(fault, f"committed evidence text fault in {path}: {fault}")


if __name__ == "__main__":
    unittest.main()
