"""Static controls for the lower-address RE-005 signed deque size pass."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-005-ser-a-deque-size"
V = runpy.run_path(str(ITEM / "verify.py"))


class DequeSize115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tgt, cls.image = V["target"]()
        cls.saved = json.loads(V["RECORDS"].read_text())
        cls.bodies = V["BODIES"].read_bytes()
        registry = V["bp"].load_registry(ROOT)
        # The census snapshot predates c76592e7bc (#3929), whose owner review moved
        # serialization windows to their real owners. Replay it under the owners it was built with.
        review = runpy.run_path(str(ROOT / "research/work-items/RE-005-node115-serialization-codec-closure/owner_review.py"))
        moved = {start: owner for start, (_, _, owner) in review["NAMED"].items() if owner != "serialization"}
        windows = [dict(w, component="serialization") if moved.get(w["start"]) == w["component"] else w
                   for w in registry["windows"] if w["target"] == "node115"]
        cls.windows = [w for w in windows if w["component"] == "serialization"
                       and w["target"] == "node115" and w["start"] < 0x4000000]
        cls.pins = registry["evidence_sha256"]

        # Keep replaying the original compiler object against its complete unlinked record.
        cls.placed, = (w for w in cls.windows if w["id"] == V["ID"])
        cls.windows = [w["prior_candidate"] if w["id"] == V["ID"] else w for w in cls.windows]

    def test_disjoint_placement_and_prior_object(self):
        linked = ROOT / "research/work-items/RE-005-node115-deque-disjoint-placement"
        row = self.placed
        old = row["prior_candidate"]
        for key in ("target", "start", "end", "id", "component", "dependency", "target_body_sha256"):
            self.assertEqual(row[key], old[key])
        self.assertIsNone(row.get("relocations"))
        self.assertEqual(row["source"]["length"], 536)
        self.assertEqual(row["source"]["offset"], 0)
        self.assertEqual(row["source"]["encoding"], "binary")
        self.assertEqual(ROOT / row["source"]["path"], linked / "linked.bin")
        self.assertEqual(ROOT / row["evidence"], linked / "comparison.json")
        for name in (row["source"]["path"], row["evidence"]):
            self.assertEqual(self.pins[name], hashlib.sha256((ROOT / name).read_bytes()).hexdigest())
        self.assertEqual((linked / "unplaced.bin").read_bytes(), self.bodies[:536])
        rebuilt = (linked / "linked.bin").read_bytes()
        self.assertEqual(rebuilt, self.tgt.body(V["START"], 536))
        self.assertEqual(sum(a != b for a, b in zip(rebuilt, self.bodies[:536])), 17)
        self.assertEqual(row["source"]["body_sha256"], hashlib.sha256(rebuilt).hexdigest())

    def test_packet_and_registry(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-ser-a-deque-size/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/probe.rs', 'harness/z_forks/bincode-fork/src/enc/write.rs', 'offline.log', 'records.json', 'verify.py'])
        subprocess.run(["sha256sum", "--check", "--quiet", "MANIFEST.sha256"], cwd=ITEM, check=True)
        for path in (V["BODIES"], V["RECORDS"]):
            self.assertEqual(self.pins[str(path.relative_to(ROOT))], hashlib.sha256(path.read_bytes()).hexdigest())
        V["verify"](self.saved, self.bodies, self.tgt, self.image, self.windows)
        row = self.saved["records"][0]
        self.assertEqual(row["comparison"]["raw_equal_bytes"], 519)
        self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 516)
        self.assertFalse(row["comparison"]["raw_equal"])
        self.assertEqual(self.saved["negative_differences"], list(range(408, 417)))

    def test_reject_same_extent_and_forged_source_digest(self):
        # Even with a new hash, the second compiler-produced loop must fail.
        candidate = copy.deepcopy(self.saved)
        alt = bytes.fromhex(candidate["negative_control"])
        candidate["records"][0]["source_body_sha256"] = hashlib.sha256(alt).hexdigest()
        with self.assertRaisesRegex(ValueError, "non-relocation difference"):
            V["compare"](candidate, alt + self.bodies[536:], self.tgt, self.image)

    def test_reject_relocation_substitution(self):
        for index, name in [(0, "limb instead of length"), (1, "length instead of limb"),
                            (2, "other limb"), (3, "other location"), (4, "other panic")]:
            with self.subTest(name=name):
                bad = copy.deepcopy(self.saved)
                rel = bad["records"][0]["relocations"]
                rel[index]["symbol"] = rel[1 if index == 0 else 0]["symbol"]
                with self.assertRaises(ValueError):
                    V["compare"](bad, self.bodies, self.tgt, self.image)

    def test_reject_wrong_location_or_got(self):
        for slot in (0x643B688, 0x6440BD8, 0x64DF520, 0x64DF6B8):
            with self.subTest(slot=slot):
                bad = copy.copy(self.image)
                bad.relative = dict(self.image.relative)
                bad.relative[slot] += 1
                with self.assertRaises(ValueError):
                    V["compare"](copy.deepcopy(self.saved), self.bodies, self.tgt, bad)

    def test_reject_frame_and_census_corruption(self):
        for field in ("fde_range", "cie", "program"):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.saved)
                bad["records"][0]["unwind"][field] = 535 if field == "fde_range" else "00"
                with self.assertRaises(ValueError):
                    V["compare"](bad, self.bodies, self.tgt, self.image)
        bad = copy.deepcopy(self.saved)
        bad["lower_mapped_slice"]["registered"] += 1
        with self.assertRaisesRegex(ValueError, "lower inventory"):
            V["verify"](bad, self.bodies, self.tgt, self.image, self.windows)


if __name__ == "__main__":
    unittest.main()
