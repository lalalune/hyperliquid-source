"""Independent byte and boundary controls for the #115 FromIterator placements."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKETS = ROOT / "research/work-items"
HERE = PACKETS / "RE-002-node115-btree-iterator-fields"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class BTreeIteratorFields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "comparison.json").read_bytes())
        cls.rows = cls.report["records"]
        cls.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if cls.report["target_sha256"] != TARGET or digest(cls.image) != TARGET:
            raise AssertionError("wrong node #115")
        # Map the executable PT_LOAD, independently of the section-based replay.
        phoff, = struct.unpack_from("<Q", cls.image, 32)
        step, count = struct.unpack_from("<HH", cls.image, 54)
        headers = [struct.unpack_from("<IIQQQQQQ", cls.image, phoff + i*step) for i in range(count)]
        load, = [h for h in headers if h[0] == 1 and h[1] & 1]
        cls.offset, cls.start, cls.size = load[2], load[3], load[5]

    def body(self, va, end):
        self.assertTrue(self.start <= va < end <= self.start + self.size)
        pos = va - self.start + self.offset
        return self.image[pos:pos + end - va]

    def test_complete_inputs_and_unmasked_results(self):
        original = (PACKETS / "RE-002-node115-collections-monomorph-census/bodies.bin").read_bytes()
        old = json.loads((HERE / "previous.json").read_bytes())
        code = (HERE / "placed.bin").read_bytes()
        trials = (HERE / "rejected.bin").read_bytes()
        self.assertEqual(len({r["start"] for r in self.rows}), 225)
        self.assertEqual(digest(code), self.report["placed_sha256"])
        self.assertEqual(digest(trials), self.report["rejected_sha256"])
        before = after = placed = unresolved = rejections = offset = 0
        for r, prev in zip(self.rows, old, strict=True):
            for key in ("id", "start", "end", "target_body_sha256"):
                self.assertEqual(r[key], prev[key])
            va, size = r["start"], r["length"]
            target = self.body(va, r["end"])
            self.assertEqual(digest(target), r["target_body_sha256"])
            pos = prev["source"]["offset"]
            raw = original[pos:pos+size]
            self.assertEqual(digest(raw), r["unlinked_sha256"])
            self.assertEqual(len(target), size)
            self.assertEqual(r["source_offset"], offset)
            actual = code[offset:offset+size]
            offset += size
            planned = bytearray(raw)
            failed = bytearray(raw)
            masks = []
            for p, kind, addend, name in r["fields"]:
                self.assertEqual((addend, raw[p:p+4]), (-4, bytes(4)))
                self.assertIn(kind, (4, 9))
                if name in r["bindings"]:
                    binding = r["bindings"][name]
                    self.assertEqual(binding, va+p+4+struct.unpack_from("<i", target, p)[0])
                    self.assertNotEqual(struct.pack("<i", binding+8-va-p-4), target[p:p+4])
                    struct.pack_into("<i", planned, p, binding-va-p-4)
                    placed += 1
                else:
                    masks.append(dict(offset=p, type=kind, width=4, addend=-4))
                    self.assertNotEqual(target[p:p+4], bytes(4))
                    unresolved += 1
                trial = r["choices"][name]["predicted"] if name in r["choices"] else r["bindings"][name]
                if trial is not None:
                    struct.pack_into("<i", failed, p, trial-va-p-4)
            self.assertEqual(planned, actual)
            self.assertEqual(masks, r["relocations"])
            diff = [i for i in range(size) if target[i] != actual[i]]
            self.assertTrue(diff)
            self.assertEqual(diff, r["differences"])
            self.assertLessEqual(set(diff), {m["offset"]+i for m in masks for i in range(4)})
            if "trial_offset" in r:
                self.assertEqual(r["trial_offset"], rejections)
                self.assertEqual(failed, trials[rejections:rejections+size])
                self.assertTrue(all(failed[i] != target[i] for i in r["missed_indices"]))
                rejections += size
            before += sum(a == b for a, b in zip(raw, target, strict=True))
            after += size - len(diff)
        self.assertEqual((offset, rejections), (len(code), len(trials)))
        self.assertEqual((offset, before, after, placed, unresolved), (85563, 77876, 82962, 1308, 732))

    def test_slot_runs_are_bracketed_outside_the_sample(self):
        meta = self.report["outside"]["interpolation"]
        starts = {r["start"] for r in self.rows}
        anchors = {int(v): w for v, w in meta["witnesses"].items()}
        self.assertFalse(starts.intersection(anchors))
        seen = {}
        for group in meta["groups"]:
            if not group["proposed"]:
                continue
            endpoints = []
            for va in (group["left"], group["right"]):
                w = anchors[va]
                self.assertEqual(digest(self.body(va, w["end"])), w["sha256"])
                (pc, slot), = w["calls"]
                self.assertTrue(va <= pc <= w["end"]-6)
                instruction = self.body(pc, pc+6)
                self.assertEqual(instruction[:2], b"\xff\x15")
                self.assertEqual(pc+6+struct.unpack_from("<i", instruction, 2)[0], slot)
                endpoints.append(slot)
            lo, hi = endpoints
            self.assertEqual(list(range(lo+8, hi, 8)), group["proposed"])
            for v, s in zip(group["measured"], group["proposed"], strict=True):
                self.assertTrue(group["left"] < v < group["right"])
                self.assertNotIn(v, seen)
                seen[v] = s
        bound = {r["start"]: addr for r in self.rows for name, addr in r["bindings"].items()
                 if "driftsort_main" in name}
        self.assertEqual(len(seen), 71)
        self.assertEqual(seen, bound)
