"""Check all three #115 server queue exits and retain the previous misses."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-channel-exit-branches"
OLD = HERE.parent / "RE-008-node115-consensus-arcinner-2c8e830"
sys.path.insert(0, str(HERE))
import verify_channels as v
from byte_progress import load_registry


def load(path):
    return json.loads(path.read_bytes())


class ChannelExitBranches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = v.image()
        cls.doc = load(HERE/"records.json")
        cls.raw = (HERE/"bodies.bin").read_bytes()
        cls.split = (HERE/"split.bin").read_bytes()
        cls.registry = load_registry(ROOT)
        path = (HERE/"records.json").relative_to(ROOT).as_posix()
        cls.windows = [w for w in cls.registry["windows"] if w.get("evidence") == path]

    def examples(self):
        for row, other in zip(self.doc["records"], self.doc["controls"], strict=True):
            a, end, offset = row["start"], row["end"], row["source_offset"]
            control = other["offset"]
            self.assertEqual((a, offset, end-a), (other["start"], control, other["length"]))
            yield a, row, self.raw[offset:offset+end-a], other, self.split[control:control+end-a]

    def test_fresh_links_and_public_queues(self):
        subprocess.run([sys.executable, "-B", "-u", HERE/"build.py"], cwd=ROOT, check=True)

    def test_whole_extents(self):
        self.assertEqual(self.doc["sha256"], v.q.SHA)
        self.assertEqual([r["start"] for r in self.doc["records"]], list(v.TYPES))
        size = fixed = fields = sites = 0
        for a, row, raw, _, _ in self.examples():
            self.assertEqual(row["source_offset"], size)
            target = self.ref.body(a, len(raw))
            self.assertEqual(row["source_body_sha256"], v.digest(raw))
            self.assertEqual(row["target_body_sha256"], v.digest(target))
            self.assertEqual(v.place(a, raw, row["relocations"]), target)
            self.assertEqual(row["comparison"], v.compare(raw, target, row["relocations"]))
            native = self.ref.frame(a)
            self.assertEqual(native["range"], len(raw))
            self.assertEqual(row["personality"], native["personality"])
            self.assertEqual(row["personality"], "rust_eh_personality")
            self.assertEqual(row["sites"], [list(s) for s in native["sites"]])
            self.assertEqual(row["cie"], native["cie"].hex())
            self.assertEqual(row["cfa"], native["cfa"].hex())
            self.assertEqual(row["table"], native["lsda"].hex())
            size += len(raw)
            fixed += row["comparison"]["equal_non_relocation_bytes"]
            fields += len(row["relocations"])
            sites += len(row["sites"])
        self.assertEqual((size, fixed, fields, sites), (594, 534, 15, 12))
        self.assertEqual(size, len(self.raw))
        self.assertEqual(size, len(self.split))

    def test_receiver_endpoints(self):
        earlier = load(v.RECEIVERS/"linked-comparison.json")
        sites = {r["start"]: r for r in earlier["records"]}
        pops, drops = set(), set()
        for a, row, _, _, _ in self.examples():
            path = row["witness"]
            self.assertEqual(v.witness(a), {k: path[k] for k in v.witness(a)})
            self.assertEqual(path["target_release_bytes"], self.ref.frame(path["release"])["range"])
            self.assertNotEqual(path["local_release_bytes"], path["target_release_bytes"])
            self.assertEqual(path["pop"], row["pop"]["start"])
            prior = sites[path["pop"]]
            self.assertEqual(prior["unlinked_sha256"], row["pop"]["source_body_sha256"])
            self.assertEqual(prior["sha256"], row["pop"]["target_body_sha256"])
            self.assertEqual(row["pop"]["relocations"], [v.field(*g) for g in v.pop_targets(path["pop"])])
            pops.add(path["pop"])
            drops.add(path["release"])
        self.assertEqual(pops, {0x2CCE960, 0x2CCEB30, 0x2CCEEA0})
        self.assertEqual(drops, {0x2CA03A0, 0x2C995F0, 0x2C99F50})

    def test_exit_intervals(self):
        h, stop = v.HIGH, v.STOP
        truth = {0x2C90380: (h, h+2), 0x2C8E400: (h+4, stop), 0x2C8E830: (h+8, stop)}
        for a, row, raw, other, control in self.examples():
            self.assertEqual(v.digest(control), other["source_sha256"])
            self.assertEqual(tuple(row["predicate"]), truth[a])
            self.assertEqual(v.interval(a, raw), truth[a])
            self.assertEqual(v.interval(a, control), truth[a])
            diff = v.contrast(a, control, other["relocations"])
            self.assertEqual(diff, other["differences"])
            self.assertEqual(diff, [i for i in range(len(raw)) if raw[i] != control[i]])
            for pos in diff:
                partial = bytearray(control)
                partial[pos] = raw[pos]
                self.assertNotEqual(v.interval(a, partial), truth[a])
                with self.assertRaises(ValueError):
                    v.contrast(a, partial, other["relocations"])
            for bits in [0, 1, h-1, *range(h, h+12), stop-1]:
                signed = bits if bits < h else bits-stop
                expected = signed <= 1-h if a == 0x2C90380 else bits >= h+(4 if a == 0x2C8E400 else 8)
                lo, hi = truth[a]
                self.assertEqual(lo <= bits < hi, expected)

    def test_corrupt_bytes_and_lengths(self):
        for a, row, raw, _, _ in self.examples():
            fields = row["relocations"]
            for changed in (raw[:-1], raw+b"\0"):
                with self.assertRaises(ValueError):
                    v.place(a, changed, fields)
            for i in range(len(raw)):
                trial = bytearray(raw)
                trial[i] ^= 1
                try:
                    actual = v.place(a, trial, fields)
                except ValueError:
                    continue
                self.assertNotEqual(actual, self.ref.body(a, len(raw)), (hex(a), i))

    def test_corrupt_operands(self):
        for a, row, raw, _, _ in self.examples():
            fields = row["relocations"]
            for i in range(len(fields)):
                for key in ("kind", "addend", "offset", "destination", "width", "role"):
                    trial = copy.deepcopy(fields)
                    if key == "role":
                        trial[i][key] += "?"
                    else:
                        trial[i][key] ^= 1
                    with self.assertRaises(ValueError):
                        v.place(a, raw, trial)
            for other in v.TYPES:
                if other == a:
                    continue
                for i in (0, 1):
                    trial = copy.deepcopy(fields)
                    trial[i]["destination"] = v.expected(other)[i][3]
                    with self.assertRaises(ValueError):
                        v.place(a, raw, trial)

    def test_no_credit_for_controls(self):
        spec = importlib.util.spec_from_file_location("earlier_check", OLD/"verify.py")
        old = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(old)
        before = load(OLD/"comparison.json")
        self.assertFalse(before["registered"])
        self.assertEqual(before["exact_candidates"], 0)
        w, = [x for x in self.windows if x["start"] == old.START]
        pins = self.registry["evidence_sha256"]
        old.check_overlap(w, before, pins)
        for name in ("eight-raw.bin", "nine-raw.bin", "boundary-raw.bin"):
            raw = (OLD/name).read_bytes()
            path = (OLD/name).relative_to(ROOT).as_posix()
            trial = copy.deepcopy(w)
            trial["source"].update(path=path, body_sha256=v.digest(raw), offset=0)
            with self.assertRaises(ValueError):
                old.check_overlap(trial, before, {**pins, path: v.digest(raw)})
        bad = copy.deepcopy(w)
        bad["source"].update(path=(HERE/"split.bin").relative_to(ROOT).as_posix(),
                             body_sha256=v.digest(self.split[-199:]))
        with self.assertRaises(ValueError):
            old.check_overlap(bad, before, {**pins, bad["source"]["path"]: v.digest(self.split)})
        for trial in ({**w, "end": w["end"]-1}, {**w, "comparison_mode": "extent-mismatch"}):
            with self.assertRaises(ValueError):
                old.check_overlap(trial, before, pins)

    def test_registry(self):
        self.assertEqual([w["start"] for w in self.windows], list(v.TYPES))
        for i, w in enumerate(self.windows):
            row = self.doc["records"][i]
            self.assertEqual(w["end"], row["end"])
            self.assertEqual(w["target_body_sha256"], row["target_body_sha256"])
            self.assertEqual((w["target"], w["component"], w["dependency"]),
                             ("node115", "foundation", "vendored-crates"))
            self.assertNotIn("comparison_mode", w)
            source = w["source"]
            self.assertEqual(source["length"], w["end"]-w["start"])
            self.assertEqual(source["offset"], row["source_offset"])
            self.assertEqual(source["body_sha256"], row["source_body_sha256"])
            self.assertEqual(source["path"], (HERE/"bodies.bin").relative_to(ROOT).as_posix())
            self.assertEqual(w["relocations"], dict(path=w["evidence"], pointer=["records", i, "relocations"]))
            for name in (w["evidence"], source["path"]):
                self.assertEqual(self.registry["evidence_sha256"][name], v.digest((ROOT/name).read_bytes()))


if __name__ == "__main__":
    unittest.main()
