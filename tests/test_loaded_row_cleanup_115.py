"""RE-008 #3926. The value pending at the growth call is outside the initialized vector."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-loaded-row-cleanup"
SHARD = "research/byte-windows/consensus-loaded-row-cleanup.json"
V = runpy.run_path(str(HERE / "verify.py"))
L, O = V["linked"], V["ownership"]


class LoadedRowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = L.elf.load_target()
        cls.placed, cls.rows, cls.gaps, cls.negative = V["rebuild"](cls.image)

    def test_two_linked_contexts_and_one_registration(self):
        self.assertEqual(self.placed, (HERE / "placed.bin").read_bytes())
        self.assertEqual(len(self.placed), 304)
        doc, calls = V["report"](self.image, self.rows, self.gaps, self.negative)
        self.assertEqual(V["dump"](doc), (HERE / "records.json").read_bytes())
        self.assertEqual(V["call_list"](calls), (HERE / "code-references.tsv").read_bytes())
        self.assertEqual(doc["compared"], {
            "windows": 21, "bytes": 4700, "fields": 104, "raw_equal": 4372, "fixed_equal": 4284,
        })
        self.assertEqual(len(self.negative["fixed_misses"]), 245)
        self.assertEqual({g["start"]: len(g["fixed_misses"]) for g in self.gaps},
                         {"0x51dda90": 766, "0x524e570": 14})
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertEqual(registry["shards"].count(SHARD), 1)
        w, = json.loads((ROOT / SHARD).read_bytes())["windows"]
        self.assertEqual((w["start"], w["end"], w["component"]), (L.ROW, L.ROW + 304, "consensus"))
        self.assertEqual(w["source"]["body_sha256"], L.digest(self.placed))
        self.assertNotIn("dependency", w)
        self.assertIsNone(w["relocations"])
        for path in (w["source"]["path"], w["evidence"]):
            self.assertEqual(L.digest((ROOT / path).read_bytes()), registry["evidence_sha256"][path])

    def test_single_hop_has_no_remaining_unregistered_target(self):
        counts, calls = O.destinations(self.image)
        self.assertEqual(counts, {"owners": 193, "unique_targets": 333, "other_registered": 332,
                                  "got_slots": 44, "address_taken_targets": 21, "via_got": 404,
                                  "direct": 788, "address_taken": 26, "memcmp": 1, "resume_plt": 79,
                                  "memcpy": 46})
        self.assertEqual(calls[hex(L.ROW)], [["0x5824570", "0x5824812", "direct"]])
        self.assertEqual(sum(map(len, calls.values())), 1218)
        windows = [w for w in O.load_registry(ROOT)["windows"] if w["target"] == "node115"]
        targets = {int(key, 16) for key in calls}
        hits = [w for w in windows if w["start"] in targets]
        self.assertEqual(len(hits), len(targets))
        self.assertEqual({w["start"] for w in hits}, targets)

    def test_all_304_bytes_and_both_copies(self):
        row, = [r for r in self.rows if r["start"] == hex(L.ROW)]
        raw = bytes.fromhex(row["raw"])
        fields = [(pos, int(dst, 16)) for pos, _, dst in row["fields"]]
        self.assertEqual(L.place(raw, fields, L.ROW), self.placed)
        for i in range(len(raw)):
            bad = raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
            if any(p <= i < p+4 for p, _ in fields):
                with self.assertRaises(ValueError):
                    L.place(bad, fields, L.ROW)
            else:
                self.assertNotEqual(L.place(bad, fields, L.ROW), self.placed)
        for at, other in [(41, 0x5B1FC50), (190, 0x5B231B0)]:
            swapped = [(p, other if p == at else addr) for p, addr in fields]
            self.assertNotEqual(L.place(raw, swapped, L.ROW), self.placed)
            with self.assertRaisesRegex(ValueError, "different #115 referent"):
                L.bind(self.image, L.imports(self.image), L.ROW, at, 4, "", other)

    def test_callback_and_growth_landing_pads_cannot_be_interchanged(self):
        im = copy.copy(self.image)
        im._frames = dict(self.image._frames)
        frame = dict(self.image.frame(L.VECTOR))
        sites = frame["sites"]
        swap = {0x5824807 - L.VECTOR: 0x5824821 - L.VECTOR, 0x5824821 - L.VECTOR: 0x5824807 - L.VECTOR}
        frame["sites"] = [(base, size, swap.get(pad, pad), action) for base, size, pad, action in sites]
        im._frames[L.VECTOR] = frame
        with self.assertRaisesRegex(ValueError, "wrong landing pad"):
            O.ownership(im)

    def test_reject_wrong_shared_buffer_drop_and_wrong_growth_slot(self):
        im = copy.copy(self.image)
        im.slots = dict(self.image.slots)
        im.slots[L.ARC] = self.image.slots[0x64EBB98]
        with self.assertRaisesRegex(ValueError, "slot target"):
            L.bind(im, L.imports(self.image), L.ROW, 76, 9, "9drop_slow", L.ARC)
        im.slots[0x64EBB98] = self.image.slots[L.ARC]
        with self.assertRaisesRegex(ValueError, "growth slot"):
            O.ownership(im)


if __name__ == "__main__":
    unittest.main()
