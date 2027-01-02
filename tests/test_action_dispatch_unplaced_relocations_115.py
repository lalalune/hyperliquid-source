"""RE-010 #3924. Placed action-dispatch windows re-registered with unplaced compiler bodies and declared relocations."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-unplaced-relocations"
SPEC = importlib.util.spec_from_file_location("unplaced_relocations_115", HERE / "build.py")
b = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b)


class UnplacedRelocations(unittest.TestCase):
    @unittest.skipUnless(b.NODE.exists(), "node #115 not installed")
    def test_reproduces(self):
        b.main([])

    def test_windows_point_at_unplaced_bodies(self):
        doc = json.loads((HERE / "relocations.json").read_text(encoding='utf-8'))
        shard = {w["id"]: w for w in json.loads(b.SHARD.read_text(encoding='utf-8'))["windows"]}
        self.assertEqual(len(doc["records"]), 17)
        for i, r in enumerate(doc["records"]):
            body = bytes.fromhex((HERE / "bodies" / ("%x.hex" % r["start"])).read_text(encoding='utf-8'))
            self.assertEqual(b.digest(body), r["source_body_sha256"])
            self.assertEqual(b.digest(body), r["rebuilt_sha256"])
            for f in r["relocations"]:
                self.assertEqual(body[f["offset"]:f["offset"] + 4], bytes(4))
            w = b.original_window(shard[r["id"]])
            self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
            self.assertEqual(w["source"], {
                "path": str(HERE.relative_to(ROOT) / "bodies" / ("%x.hex" % r["start"])),
                "encoding": "hex", "offset": 0, "length": len(body),
                "body_sha256": r["source_body_sha256"],
            })
            self.assertEqual(w["relocations"], {
                "path": str((HERE / "relocations.json").relative_to(ROOT)),
                "pointer": ["records", i, "relocations"],
            })

    def test_wave1_placements_recover_the_same_unplaced_bodies(self):
        wave = HERE.parent / "RE-010-i3924-action-dispatch-relocations-wave1"
        comparison = wave / "comparison.json"
        rows = json.loads(comparison.read_text(encoding='utf-8'))["records"]
        placed = (wave / "placed.bin").read_bytes()
        shard = {w["id"]: w for w in json.loads(b.SHARD.read_text(encoding='utf-8'))["windows"]}
        records = {r["id"]: r for r in json.loads((HERE / "relocations.json").read_text(encoding='utf-8'))["records"]}
        promoted = set()
        for i, row in enumerate(rows):
            if row["id"] not in records:
                continue
            r = records[row["id"]]
            promoted.add(r["start"])
            w = b.candidate_for(shard[row["id"]], comparison.relative_to(ROOT).as_posix())
            self.assertEqual((w["start"], w["end"]), (row["start"], row["end"]))
            self.assertEqual(w["target_body_sha256"], row["target_body_sha256"])
            self.assertEqual(w["source"], {
                "path": str((wave / "placed.bin").relative_to(ROOT)), "encoding": "binary",
                "offset": row["source_offset"], "length": r["end"] - r["start"],
                "body_sha256": row["source_body_sha256"],
            })
            start = row["source_offset"]
            body = placed[start:start + w["source"]["length"]]
            self.assertEqual(b.digest(body), row["source_body_sha256"])
            self.assertEqual(b.digest(b.unplace(body, r["relocations"])), r["rebuilt_sha256"])
            # The surviving fields must still be zero and point to the new comparison.
            original = bytes.fromhex((ROOT / r["placed_source"]).read_text(encoding='utf-8'))
            remaining = []
            for field in r["relocations"]:
                off = field["offset"]
                if body[off:off + 4] == bytes(4):
                    remaining.append({k: field[k] for k in ("offset", "width", "kind", "addend")})
                else:
                    self.assertEqual(body[off:off + 4], original[off:off + 4])
            self.assertEqual(row["relocations"], remaining)
            if remaining:
                self.assertEqual(w["relocations"], {
                    "path": w["evidence"], "pointer": ["records", i, "relocations"],
                })
            else:
                self.assertNotIn("relocations", w)
                self.assertEqual(row["source_body_sha256"], w["target_body_sha256"])
        self.assertEqual(promoted, {0x58693a0, 0x58c08c0, 0x532fc60, 0x58c39e0, 0x52562e0})

    def test_replay_rejects_missing_or_mismatched_prior(self):
        active = next(w for w in json.loads(b.SHARD.read_text(encoding='utf-8'))["windows"] if w["start"] == 0x532fc60)
        prior = active["prior_candidate"]
        promoted_again = dict(active, evidence="later/comparison.json", prior_candidate=active)
        self.assertIs(b.original_window(promoted_again), b.original_window(active))
        with self.assertRaisesRegex(SystemExit, "missing original candidate"):
            b.original_window(dict(active, prior_candidate=None))
        for key in ("id", "target", "component", "start", "end", "target_body_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(SystemExit, "target mismatch"):
                b.original_window(dict(active, prior_candidate={**prior, key: None}))

    def test_wrong_body_rejected(self):
        doc = json.loads((HERE / "relocations.json").read_text(encoding='utf-8'))
        r = doc["records"][0]
        body = bytearray.fromhex((HERE / "bodies" / ("%x.hex" % r["start"])).read_text(encoding='utf-8'))
        body[0] ^= 1
        self.assertNotEqual(b.digest(bytes(body)), r["rebuilt_sha256"])


if __name__ == "__main__":
    unittest.main()
