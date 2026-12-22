"""Tests for the node #115 per-group materialize step model.

Runnable under plain python3 (pytest is not installed on this VM):
    python3 tests/test_per_group_materialize_115.py
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import per_group_materialize_115 as subject

PACKET = (
    Path(__file__).resolve().parents[1]
    / "research" / "work-items" / "RE-001-per-group-materialize-115"
)


class RecordingAllocator:
    """Allocator oracle returning a fresh token per call."""

    def __init__(self):
        self.calls = []
        self.count = 0

    def __call__(self, size, rdx, rcx):
        self.calls.append((size, rdx, rcx))
        token = "buf%d" % self.count
        self.count += 1
        return token


def make_element(f00=0x11, seg1=b"AB", seg2=b"CDE"):
    return {"f00": f00, "f08": 0x22, "f10": 0x33, "f18": 0x44,
            "f20": 0x55, "seg1": seg1, "seg2": seg2}


def run(group, allocator=None):
    allocator = allocator or RecordingAllocator()
    out = {}
    result = subject.materialize(out, group, allocator)
    return allocator, out, result


class FactoryTests(unittest.TestCase):
    def test_factory_leaf_form(self):
        self.assertEqual(subject.factory_value(0, 0), 0)
        self.assertEqual(subject.factory_value(0xFF, 0), 0xFF)
        self.assertEqual(subject.factory_value(0, 1), 1 << 62)
        self.assertEqual(subject.factory_value(0x123, 3),
                         0x123 | (3 << 62))
        self.assertEqual(subject.factory_value(0, 4), 0)

    def test_init_pattern(self):
        pattern = subject.init_pattern()
        self.assertEqual(pattern[0x00], 0)
        self.assertEqual(pattern[0x08], 0)
        self.assertEqual(pattern[0x10], 0)
        self.assertEqual(pattern[0x18], 0x00FFFFFFFFFFFFFF)
        self.assertEqual(pattern[0x20], 0)
        self.assertEqual(pattern[0x28], 0)
        self.assertEqual(pattern[0x30], 0x4376FD)
        self.assertEqual(pattern[0x38], 0)
        self.assertEqual(pattern[0x40], 0x4376FD)
        self.assertEqual(pattern[0x48], 0)
        self.assertEqual(len(pattern), 10)


class MaterializeTests(unittest.TestCase):
    def test_empty_span(self):
        allocator, out, result = run({"byte_span": 0, "elements": []})
        self.assertEqual(out, {"count": 0, "buffer": "buf0"})
        self.assertEqual(result["slots"], [])
        self.assertEqual(result["init_slots"], [])
        self.assertEqual(allocator.calls, [(0, 0, 0)])

    def test_two_elements_end_to_end(self):
        elements = [make_element(0x11), make_element(0x99, b"W", b"XYZ")]
        allocator, out, result = run(
            {"byte_span": 16, "elements": elements})
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["buffer"], "buf0")
        self.assertEqual(len(result["init_slots"]), 2)
        self.assertEqual(result["calls"]["factory"], 2)
        self.assertEqual(len(result["slots"]), 2)
        slot0 = result["slots"][0]
        self.assertEqual(slot0[0x00], 0x11)
        self.assertEqual(slot0[0x08], 0x22)
        self.assertEqual(slot0[0x10], 0x33)
        self.assertEqual(slot0[0x18], 0x44)
        self.assertEqual(slot0[0x20], 0x55)
        self.assertEqual(slot0[0x28], ("element", 0))
        self.assertEqual(slot0[0x30], ("buffer", "buf1"))
        self.assertEqual(slot0[0x38], 2)
        self.assertEqual(slot0[0x40], ("buffer_offset", "buf1", 2))
        self.assertEqual(slot0[0x48], 3)
        self.assertEqual(result["concats"][0], b"ABCDE")
        slot1 = result["slots"][1]
        self.assertEqual(slot1[0x00], 0x99)
        self.assertEqual(slot1[0x38], 1)
        self.assertEqual(slot1[0x48], 3)
        self.assertEqual(result["concats"][1], b"WXYZ")
        # Allocator call order: bulk buffer, then one concat per
        # element; every fill call carries trailing arguments (0, 0)
        # (xor %edx at 0x5f6a734 and xor %ecx at 0x5f6a756 each
        # iteration), not a previous-element pointer.
        self.assertEqual(allocator.calls, [
            (160, 0, 0),
            (5, 0, 0),
            (4, 0, 0),
        ])

    def test_partial_span_materializes_one_element(self):
        allocator, out, result = run(
            {"byte_span": 5, "elements": [make_element()]})
        self.assertEqual(out["count"], 0)
        self.assertEqual(result["init_slots"], [])
        self.assertEqual(len(result["slots"]), 1)
        self.assertEqual(result["slots"][0][0x38], 2)
        self.assertEqual(allocator.calls, [(0, 0, 0), (5, 0, 0)])

    def test_partial_span_missing_element_is_guarded(self):
        with self.assertRaises(ValueError):
            run({"byte_span": 5, "elements": []})

    def test_negative_span_throws_after_allocator_call(self):
        allocator = RecordingAllocator()
        out = {}
        with self.assertRaises(subject.BadArrayNewLength):
            subject.materialize(
                out, {"byte_span": -8, "elements": []}, allocator)
        # The bulk allocator call happens before the native throw.
        self.assertEqual(len(allocator.calls), 1)
        self.assertEqual(out["count"], -1)

    def test_most_negative_span_throws(self):
        # Byte span -2**63 reads unsigned as 2**63, above the span
        # limit, so the length throw fires before any loop.
        allocator = RecordingAllocator()
        out = {}
        with self.assertRaises(subject.BadArrayNewLength):
            subject.materialize(
                out, {"byte_span": -(1 << 63), "elements": []},
                allocator)
        self.assertEqual(len(allocator.calls), 1)
        self.assertEqual(out["count"], -(1 << 60))

    def test_huge_span_throws(self):
        allocator = RecordingAllocator()
        with self.assertRaises(subject.BadArrayNewLength):
            subject.materialize(
                {}, {"byte_span": 0xcccccccccccccc9, "elements": []},
                allocator)
        self.assertEqual(len(allocator.calls), 1)

    def test_span_limit_constant(self):
        # The native check fires only strictly above the limit; the
        # huge-span test above covers the firing arm, and this pins
        # the constant itself (a span at the limit is not modeled
        # end to end because its count is astronomically large).
        self.assertEqual(subject.SPAN_LIMIT, 0xcccccccccccccc8)

    def test_empty_segments(self):
        _, _, result = run(
            {"byte_span": 8, "elements": [make_element(0x11, b"", b"")]})
        self.assertEqual(result["concats"][0], b"")
        self.assertEqual(result["slots"][0][0x38], 0)
        self.assertEqual(result["slots"][0][0x48], 0)

    def test_init_slots_are_overwritten(self):
        _, _, result = run(
            {"byte_span": 8, "elements": [make_element()]})
        self.assertEqual(result["init_slots"][0][0x30], 0x4376FD)
        self.assertEqual(result["slots"][0][0x30], ("buffer", "buf1"))
        self.assertNotEqual(result["slots"][0][0x30],
                            result["init_slots"][0][0x30])

    def test_native_width_exactness_2300(self):
        from array import array
        # byte_span is a signed qword and element fields qwords:
        # bool/float spellings refuse before out/allocator effects.
        for bad in (True, 1.0, "8", None):
            allocator = RecordingAllocator()
            out = {}
            with self.assertRaises(ValueError):
                subject.materialize(
                    out, {"byte_span": bad, "elements": []}, allocator)
            self.assertEqual((out, allocator.calls), ({}, []))
            allocator = RecordingAllocator()
            out = {}
            elt = make_element()
            elt["f10"] = bad
            with self.assertRaises(ValueError):
                subject.materialize(
                    out, {"byte_span": 8, "elements": [elt]}, allocator)
            self.assertEqual((out, allocator.calls), ({}, []))
        with self.assertRaises(ValueError):
            subject.factory_value(True, 0)
        # Segments are raw byte buffers measured in underlying
        # bytes; wide fields wrap; elements past the fill count
        # and on the overlong-span arm stay unread.
        elt = make_element(f00=(1 << 64) + 0x11,
                           seg1=memoryview(array("H", b"AB")),
                           seg2=bytearray(b"C"))
        allocator, out, result = run(
            {"byte_span": 8, "elements": [elt, "unread"]})
        self.assertEqual(result["slots"][0][0x00], 0x11)
        self.assertEqual(result["concats"], [b"ABC"])
        allocator = RecordingAllocator()
        with self.assertRaises(subject.BadArrayNewLength):
            subject.materialize(
                {}, {"byte_span": -8, "elements": ["unread"]}, allocator)
        self.assertEqual(len(allocator.calls), 1)

    def test_packet_records(self):
        record = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(record["task"], "RE-001")
        self.assertEqual(record["windows"][0]["name"], "main")
        self.assertEqual(record["windows"][0]["size"], 455)
        self.assertEqual(record["windows"][1]["name"], "factory")
        self.assertEqual(record["windows"][1]["size"], 15)
        blob = json.dumps(record)
        self.assertNotIn("endbr64", blob)
        self.assertNotIn("movq", blob)



class TestSizeOnlyAllocator(unittest.TestCase):
    def test_size_only_allocator_is_wrapped(self):
        sizes = []

        def allocator(size):
            sizes.append(size)
            return ("buf", size)

        out = {}
        result = subject.materialize(
            out,
            {"byte_span": 8,
             "elements": [make_element()]},
            allocator)
        self.assertEqual(sizes, [80, 5])
        self.assertEqual(out, {"count": 1, "buffer": ("buf", 80)})
        self.assertEqual(len(result["slots"]), 1)
        self.assertEqual(result["concats"], [b"ABCDE"])



class ExactContainersAndCaptureTests(unittest.TestCase):
    def test_containers_buffers_and_capture_read_exactly(self):
        from array import array

        def elt(**kw):
            base = {"f00": 1, "f08": 2, "f10": 3, "f18": 4,
                    "f20": 5, "seg1": b"AB", "seg2": b"C"}
            base.update(kw)
            return base

        def alloc(size, rdx, rcx):
            return ("buf", size)

        # A subclass segment refuses: the buffer protocol
        # does not read its storage, because __buffer__ can
        # spell bytes the segment never held (and a strided
        # __buffer__ view would be compacted by tobytes()
        # past the contiguity gate). A dict range of elements
        # likewise refuses instead of faulting raw.
        class BytesLie(bytes):
            def __bytes__(self):
                return b"ZZ"

        class BufferLieBytes(bytes):
            def __buffer__(self, flags):
                return memoryview(b"EVIL!")

        class BufferLieBytearray(bytearray):
            def __buffer__(self, flags):
                return memoryview(b"EVIL!")

        class StridedBufferLie(bytes):
            def __buffer__(self, flags):
                return memoryview(b"aXbXcX")[::2]

        for seg in (BytesLie(b"AB"), BufferLieBytes(b"AB"),
                    BufferLieBytearray(b"AB"),
                    StridedBufferLie(b"AB")):
            with self.assertRaises(ValueError):
                subject.materialize(
                    {}, {"byte_span": 8,
                         "elements": [elt(seg1=seg)]}, alloc)
        # Positive controls: exact bytes, bytearray and a
        # contiguous 1-D memoryview still copy their storage.
        for seg in (b"AB", bytearray(b"AB"), memoryview(b"AB")):
            result = subject.materialize(
                {}, {"byte_span": 8,
                     "elements": [elt(seg1=seg)]}, alloc)
            self.assertEqual(result["concats"], [b"ABC"])
        with self.assertRaises(ValueError):
            subject.materialize(
                {}, {"byte_span": 8, "elements": {0: elt()}}, alloc)
        with self.assertRaises(ValueError):
            subject.materialize({}, {"elements": []}, alloc)
        with self.assertRaises(ValueError):
            subject.materialize(
                {}, {"byte_span": 8, "elements": [elt()]}, 42)
        # A strided or multi-dimensional segment is not the raw
        # byte buffer memcpy copies: tobytes() compacts a
        # strided view (every other byte) and flattens a
        # multi-dimensional one into the concatenation.
        for seg in (memoryview(b"aXbX")[::2],
                    memoryview(b"ab")[::-1],
                    memoryview(b"abcd").cast("B", [2, 2])):
            with self.assertRaises(ValueError):
                subject.materialize(
                    {}, {"byte_span": 8,
                         "elements": [elt(seg1=seg)]}, alloc)
        # The fill copies the elements captured before the
        # allocator ran: an allocator rewriting an element
        # cannot change the concatenated segment.
        target = elt()

        def mutating(size, rdx, rcx):
            target["seg1"] = b"ZZ"
            return ("buf", size)

        result = subject.materialize(
            {}, {"byte_span": 8, "elements": [target]}, mutating)
        self.assertEqual(result["concats"], [b"ABC"])

    def test_exact_field_keys_required(self):
        # A str-subclass key hash-equals the field name, so the
        # plain lookup in _field spelled the group/element
        # records through keys nobody stored under those names.
        class SubStr(str):
            pass

        def elt():
            return {"f00": 1, "f08": 2, "f10": 3, "f18": 4,
                    "f20": 5, "seg1": b"AB", "seg2": b"C"}

        calls = []

        def alloc(size, rdx, rcx):
            calls.append(size)
            return ("buf", size)

        bad_groups = [
            {SubStr("byte_span"): 8, "elements": [elt()]},
            {"byte_span": 8, SubStr("elements"): [elt()]},
        ]
        for field in ("f00", "seg1"):
            element = elt()
            element[SubStr(field)] = element.pop(field)
            bad_groups.append({"byte_span": 8,
                               "elements": [element]})
        for group in bad_groups:
            with self.assertRaises(ValueError):
                subject.materialize({}, group, alloc)
        # Refusal lands before the allocator is ever called.
        self.assertEqual(calls, [])
        # Exact keys still materialize as before.
        result = subject.materialize(
            {}, {"byte_span": 8, "elements": [elt()]}, alloc)
        self.assertEqual(result["concats"], [b"ABC"])

    def test_exact_out_store_keys_required(self):
        # A pre-existing str-subclass key in out keeps the
        # count/buffer store under that spelling (the exact-key
        # store lands in the same slot), and the allocator can
        # respell a key while it runs, bulk or concat call.
        class SubStr(str):
            pass

        def elt():
            return {"f00": 1, "f08": 2, "f10": 3, "f18": 4,
                    "f20": 5, "seg1": b"AB", "seg2": b"C"}

        group = {"byte_span": 8, "elements": [elt()]}
        calls = []

        def alloc(size, rdx, rcx):
            calls.append(size)
            return ("buf", size)

        for field in ("count", "buffer"):
            out = {SubStr(field): 999}
            with self.assertRaises(ValueError):
                subject.materialize(out, group, alloc)
            # Refusal lands before any store or allocator call.
            self.assertEqual(list(out.values()), [999])
        self.assertEqual(calls, [])

        # On the overlong-span throw arm "buffer" is never
        # stored, so a respelled buffer key stays unread there.
        out = {SubStr("buffer"): 999}
        with self.assertRaises(subject.BadArrayNewLength):
            subject.materialize(
                out, {"byte_span": -8, "elements": []}, alloc)

        # An allocator respelling a store key mid-run refuses
        # instead of handing back the respelled record, on
        # both the bulk call and a later concat call.
        for plant_on in (1, 2):
            out = {}
            seen = []

            def respelling(size, rdx, rcx, plant_on=plant_on,
                           out=out, seen=seen):
                seen.append(size)
                if len(seen) == plant_on:
                    # On the concat call the exact key already
                    # exists, so respelling deletes it first.
                    out.pop("buffer", None)
                    out[SubStr("buffer")] = "planted"
                return ("buf", size)

            with self.assertRaises(ValueError):
                subject.materialize(out, group, respelling)

        # Exact keys still materialize as before.
        out = {}
        result = subject.materialize(out, group, alloc)
        self.assertEqual(out, {"count": 1, "buffer": ("buf", 80)})
        self.assertEqual(result["concats"], [b"ABC"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
