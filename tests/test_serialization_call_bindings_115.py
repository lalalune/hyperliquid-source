"""RE-005 #3907. Replay each placement and test both sides of the cleanup split."""
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3907-serialization-call-bindings"
SHARD = "research/byte-windows/serialization-i3907-call-bindings.json"
V = runpy.run_path(str(HERE / "verify.py"))


class CallBindings115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["elf"].load_target()
        cache = ROOT / "work/i3907-call-bindings/allocator"
        cache.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            cls.records, cls.bodies, cls.unwind, cls.links, cls.gaps = V["fresh"](cls.image, Path(tmp), cache)

    def test_complete_windows_and_only_their_prior_fields_change(self):
        placed, report = V["inspect"](self.image, self.records, self.bodies, self.unwind, self.gaps)
        self.assertEqual(report, (HERE / "records.json").read_bytes())
        self.assertEqual(placed, (HERE / "placed.bin").read_bytes())
        self.assertEqual(len(placed), 2014)
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertEqual(index["shards"].count(SHARD), 1)
        windows = json.loads((ROOT / SHARD).read_bytes())["windows"]
        self.assertEqual(tuple(w["start"] for w in windows), V["ROOTS"])
        for name in ("placed.bin", "records.json"):
            path = HERE / name
            self.assertEqual(index["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             V["digest"](path.read_bytes()))
        counts = []
        for w, r in zip(windows, json.loads(report)["records"], strict=True):
            self.assertIsNone(w.get("relocations"))
            old = w["prior_candidate"]
            for key in ("component", "target", "start", "end", "target_body_sha256"):
                self.assertEqual(w[key], old[key])
            self.assertEqual(w["component"], "serialization")
            self.assertEqual(w["source"]["offset"], r["offset"])
            self.assertEqual(w["source"]["body_sha256"], r["placed_sha256"])
            self.assertEqual(w["end"] - w["start"], r["placed_equal_bytes"])
            ref = old["source"]
            prior = (ROOT / ref["path"]).read_bytes()[ref["offset"]:][:ref["length"]]
            self.assertEqual(V["digest"](prior), ref["body_sha256"])
            mask = {x["offset"] + i for x in r["relocations"] for i in range(4)}
            result = placed[r["offset"]:][:r["size"]]
            changed = {i for i, (x, y) in enumerate(zip(prior, result, strict=True)) if x != y}
            self.assertTrue(changed <= mask)
            counts.append(len(changed))
        self.assertEqual(counts, [6, 46, 20, 6])

    def test_one_link_has_both_copies(self):
        inner, outer = V["GROUP_DROP"], V["OUTER_DROP"]
        self.assertNotEqual(self.links[inner], self.links[outer])
        self.assertEqual(self.bodies[inner], self.bodies[outer])
        self.assertEqual(len(self.bodies[inner]), 232)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            no_consumer = V["heartbeat"](Path(tmp), False)
        self.assertEqual((no_consumer[V["PREFIX"]], no_consumer[inner]), (827, 121))

    def test_reject_other_real_instances(self):
        # Addresses, not just the shapes of the other copies, matter.
        for va, changes in [
            (V["CLOCK"], {67: 0x5659E00, 98: 0x5821150}),
            (V["PEERS"], {490: 0x515D170}),
            (V["PENDING"], {37: 0x2AB8E20, 59: 0x2AC6430, 77: 0x2AC6430}),
            (V["PREFIX"], {705: V["OUTER_DROP"], 723: V["OUTER_DROP"]}),
            (V["SNAP"], {645: V["GROUP_DROP"]}),
            (V["PREFIX_DROP"], {15: V["GROUP_DROP"]}),
        ]:
            fields = copy.deepcopy(self.records[va]["relocations"])
            for field in fields:
                if field["offset"] in changes:
                    field["destination"] = hex(changes[field["offset"]])
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "placed mismatch"):
                V["compare"](self.image, va, self.bodies[va], fields)

    def test_reject_every_single_byte_change_and_truncation(self):
        for va in V["ROOTS"]:
            code, fields = self.bodies[va], self.records[va]["relocations"]
            for i in range(len(code)):
                bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                with self.assertRaises(ValueError):
                    V["compare"](self.image, va, bad, fields)
            with self.assertRaisesRegex(ValueError, "full FDE"):
                V["compare"](self.image, va, code[:-1], fields)

    def test_reject_stale_evidence(self):
        for va, pos, key, value in [(V["PREFIX"], 0, "literal", "ff"),
                                    (V["CLOCK"], 2, "resolved", "0x1689590"),
                                    (V["CLOCK"], 0, "addend", 0),
                                    (V["PEERS"], 0, "width", 8),
                                    (V["PEERS"], 0, "type", 4),
                                    (V["PENDING"], 1, "offset", 28)]:
            fields = copy.deepcopy(self.records[va]["relocations"])
            fields[pos][key] = value
            with self.subTest(va=hex(va), key=key), self.assertRaises(ValueError):
                V["compare"](self.image, va, self.bodies[va], fields)
        for key in ("cie", "program", "lsda"):
            row = dict(self.records[V["PEERS"]], **{key: "01"})
            with self.assertRaises(ValueError):
                V["archived_frame"](self.image, V["PEERS"], row)


if __name__ == "__main__":
    unittest.main()
