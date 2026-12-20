"""RE-005 #3907. Direct diagnostic references, panic records and the core formatter table."""
from collections import Counter
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3907-serialization-diagnostic-objects"
SHARD = "research/data-windows/serialization-diagnostic-objects.json"
V = runpy.run_path(str(HERE / "verify.py"))
S = V["src"]


class DiagnosticObjects115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = S.elf.load_target()
        cls.code = (HERE / "owners.bin").read_bytes()
        cls.facts = json.loads((HERE / "compiler.json").read_bytes())
        cls.references = V["scan"](cls.image)
        cls.dynamic = V["dynamic"](cls.image)
        cls.data, cls.slots, _ = V["recover"](cls.image, cls.code, cls.facts, cls.references)

    def test_registration_and_raw_replay(self):
        data, report = V["verify"](self.image, self.code, self.facts)
        self.assertEqual((HERE / "placed.bin").read_bytes(), data)
        self.assertEqual((HERE / "records.json").read_bytes(), V["dump"](report))
        self.assertEqual(report["summary"], {
            "users": 74, "references": 119, "location_uses": 64,
            "data_objects": 51, "raw_bytes": 1398, "relative_slots": 15,
            "bytes_by_owner": {"serialization": 1222, "rust-core": 57, "rust-alloc": 119},
            "support_functions": 23, "support_bytes": 21097, "unplaced_equal": 19912,
            "non_field_equal": 19853,
        })
        registry = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(registry["shards"].count(SHARD), 1)
        for name in ("placed.bin", "compiler.json", "records.json", "owners.bin"):
            path = HERE / name
            self.assertEqual(registry["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             S.digest(path.read_bytes()))
        windows = json.loads((ROOT / SHARD).read_bytes())["data_windows"]
        self.assertEqual(len(windows), len(self.data))
        for i, (w, r) in enumerate(zip(windows, report["data"], strict=True)):
            self.assertEqual((w["address"], w["size"], w["source"]["offset"], w["target_body_sha256"]),
                             (int(r["address"], 16), r["size"], r["offset"], r["sha256"]))
            self.assertEqual(w.get("dependency", w["component"]), r["owner"])
            expected = {"path": w["evidence"], "pointer": ["data", i, "relocations"]}
            self.assertEqual(w.get("relocations"), expected if r["relocations"] else None)

    def test_corrupt_every_file_byte(self):
        for va, blob in self.data.items():
            for pos in range(len(blob)):
                changed = blob[:pos] + bytes([blob[pos] ^ 1]) + blob[pos+1:]
                with self.assertRaisesRegex(ValueError, "object mismatch"):
                    V["compare_data"](self.image, self.dynamic, va, changed, self.slots.get(va, []))

    def test_reject_misdirected_or_missing_relative_words(self):
        for va, records in self.slots.items():
            for pos, dst in records:
                wrong = (0x1686B70 if dst == 0x1686BD0 else 0x1686BD0) if va == S.ADAPTER else 0x439C31
                if dst == wrong:
                    wrong = 0x434850
                self.assertNotEqual(dst, wrong)
                for value in ((8, wrong), (1, dst), None):
                    with self.subTest(va=hex(va), slot=pos, value=value), self.assertRaisesRegex(
                            ValueError, "RELATIVE slot"):
                        bad = {k: self.dynamic[k] for k in range(va, va+len(self.data[va])) if k in self.dynamic}
                        if value is None:
                            del bad[va+pos]
                        else:
                            bad[va+pos] = value
                        V["compare_data"](self.image, bad, va, self.data[va], records)

    def test_all_callers_and_scoped_ownership(self):
        counts = Counter(dst for dst, _ in self.references.values())
        self.assertEqual(sum(counts[x] for x in V["STRINGS"]), 49)
        self.assertEqual(counts[S.ADAPTER], 6)
        self.assertEqual([sum(counts[x] for x in V["SITES"][k][1]) for k in
                          ("count", "refund", "words", "consumed", "navigate")], [33, 25, 2, 3, 1])
        self.assertEqual({a for a in self.data if a not in counts}, {s[0] for s in V["SITES"].values()})
        bad = copy.deepcopy(self.facts)
        row, = [r for r in bad["functions"] if r.get("method") == "9write_str"]
        row["method"] = "10write_char"
        with self.assertRaisesRegex(ValueError, "method or unwind"):
            V["recover"](self.image, self.code, bad, self.references)
        bad = copy.deepcopy(self.facts)
        row, = [r for r in bad["functions"] if r["start"] == "0x4ece880"]
        row["bindings"]["504"]["raw"] = "00"
        with self.assertRaisesRegex(ValueError, "inconsistent shared"):
            V["recover"](self.image, self.code, bad, self.references)

    def test_two_upstream_layouts(self):
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            original = S.operations(Path(tmp), False)
        split = S.get_operations(tests=True)
        self.assertEqual(split, self.facts["operations"])
        self.assertEqual(original["consumed"]["body"], split["consumed"]["body"])
        for name in ("count", "refund", "words"):
            self.assertEqual(original[name], split[name])
        self.assertEqual([result["consumed"]["records"][0]["line"] for result in (original, split)], [170, 171])
        facts = dict(self.facts, operations=original)
        candidate, rels, _ = V["recover"](self.image, self.code, facts, self.references)
        va = 0x64B0F20
        self.assertEqual(rels, self.slots)
        self.assertEqual([addr for addr, data in candidate.items() if self.data[addr] != data], [va])
        with self.assertRaisesRegex(ValueError, "object mismatch"):
            V["compare_data"](self.image, self.dynamic, va, candidate[va], rels[va])


if __name__ == "__main__":
    unittest.main()
