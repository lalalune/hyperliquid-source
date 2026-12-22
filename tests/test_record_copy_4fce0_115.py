"""Tests for the node #115 record copy model (0x5d4fce0, RE-001)."""
import unittest

from tools.record_copy_4fce0_115 import (
    NullRecordError, clone_string, copy_record)


def new_tracker():
    return {"strings": {}, "freed": set()}


def alloc(tracker, text):
    alloc_id = f"alloc{len(tracker['strings'])}"
    tracker["strings"][alloc_id] = text
    return alloc_id


class RecordCopyTest(unittest.TestCase):
    def test_fresh_dest_full_copy(self):
        tracker = new_tracker()
        src_id = alloc(tracker, "hello")
        src = {"field32": 0xDEADBEEF, "field16": 0x1234,
               "pad": "AB", "text": src_id}
        dest = {"field32": 0, "field16": 0, "pad": "ZZ", "text": None}
        out = copy_record(dest, src, tracker)
        self.assertEqual(dest["field32"], 0xDEADBEEF)
        self.assertEqual(dest["field16"], 0x1234)
        self.assertEqual(dest["pad"], "ZZ")  # +0x06..+0x07 untouched
        self.assertIsNotNone(dest["text"])
        self.assertNotEqual(dest["text"], src_id)  # fresh clone
        self.assertEqual(tracker["strings"][dest["text"]], "hello")
        self.assertEqual(out, {"dropped_old": None, "freed": []})

    def test_null_source_string(self):
        tracker = new_tracker()
        src = {"field32": 7, "field16": 3, "pad": "Q", "text": None}
        dest = {"field32": 0, "field16": 0, "pad": "Q", "text": None}
        out = copy_record(dest, src, tracker)
        self.assertEqual(dest["text"], None)
        self.assertEqual(tracker["strings"], {})
        self.assertEqual(out["freed"], [])

    def test_copy_state_stops_at_first_nul(self):
        for text, expected in (("a\0b", "a"), ("\0tail", ""), ("abc", "abc")):
            tracker = new_tracker()
            ident = alloc(tracker, text)
            src = {"field32": 5, "field16": 0, "text": ident}
            dest = {}
            copy_record(dest, src, tracker)
            self.assertNotEqual(dest["text"], ident)
            self.assertEqual(tracker["strings"][dest["text"]], expected)
            self.assertEqual(tracker["strings"][ident], text)

    def test_empty_string_clones(self):
        tracker = new_tracker()
        src_id = alloc(tracker, "")
        src = {"field32": 1, "field16": 2, "pad": "P", "text": src_id}
        dest = {"field32": 0, "field16": 0, "pad": "P", "text": None}
        copy_record(dest, src, tracker)
        self.assertEqual(tracker["strings"][dest["text"]], "")

    def test_prefilled_dest_old_string_dropped_not_freed(self):
        # The observed leak: the old destination string is dropped
        # by the prologue zero with no delete, and the post-clone
        # delete check is dead, so it stays allocated.
        tracker = new_tracker()
        old_id = alloc(tracker, "old")
        src_id = alloc(tracker, "new")
        src = {"field32": 9, "field16": 9, "pad": "P", "text": src_id}
        dest = {"field32": 0, "field16": 0, "pad": "P", "text": old_id}
        out = copy_record(dest, src, tracker)
        self.assertEqual(out["dropped_old"], old_id)
        self.assertEqual(out["freed"], [])
        self.assertNotIn(old_id, tracker["freed"])
        self.assertIn(old_id, tracker["strings"])
        self.assertEqual(tracker["strings"][dest["text"]], "new")

    def test_prefilled_dest_null_source_drops_old(self):
        tracker = new_tracker()
        old_id = alloc(tracker, "old")
        src = {"field32": 0, "field16": 0, "pad": "P", "text": None}
        dest = {"field32": 0, "field16": 0, "pad": "P", "text": old_id}
        out = copy_record(dest, src, tracker)
        self.assertEqual(dest["text"], None)
        self.assertEqual(out["dropped_old"], old_id)
        self.assertEqual(out["freed"], [])

    def test_clone_helper_direct(self):
        tracker = new_tracker()
        new_id = clone_string("abc", tracker)
        self.assertEqual(tracker["strings"][new_id], "abc")

    def test_clone_id_fresh_with_noncontiguous_tracker(self):
        # Seeded tracker whose only id is alloc1: len() == 1, so a
        # len-derived id would alias the source allocation itself.
        tracker = {"strings": {"alloc1": "hello"}, "freed": set()}
        src = {"field32": 1, "field16": 2, "pad": "P", "text": "alloc1"}
        dest = {"field32": 0, "field16": 0, "pad": "P", "text": None}
        copy_record(dest, src, tracker)
        self.assertNotEqual(dest["text"], "alloc1")
        self.assertEqual(tracker["strings"]["alloc1"], "hello")
        self.assertEqual(tracker["strings"][dest["text"]], "hello")
        self.assertEqual(len(tracker["strings"]), 2)

    def test_copy_reads_fields_at_native_width(self):
        # The u32 at +0x00 moves through %eax and the u16 at +0x04
        # through %ax, so bits above the field width are dropped.
        tracker = new_tracker()
        src = {"field32": 0x100000005, "field16": 0x10001,
               "pad": "AB", "text": None}
        dest = {"field32": 0, "field16": 0, "pad": "ZZ", "text": None}
        copy_record(dest, src, tracker)
        self.assertEqual(dest["field32"], 5)
        self.assertEqual(dest["field16"], 1)
        self.assertEqual(dest["pad"], "ZZ")  # +0x06..+0x07 untouched

        src = {"field32": -1, "field16": -1, "pad": "AB", "text": None}
        dest = {"field32": 0, "field16": 0, "pad": "ZZ", "text": None}
        copy_record(dest, src, tracker)
        self.assertEqual(dest["field32"], 0xFFFFFFFF)
        self.assertEqual(dest["field16"], 0xFFFF)

    def test_scalar_fields_must_be_exact_integers(self):
        # bool/non-integer fields must not alias the u32/u16 native
        # operands, and rejection leaves the destination (including
        # its old string pointer) completely untouched.
        for field in ("field32", "field16"):
            for bad in (True, 1.0, "1"):
                tracker = new_tracker()
                old_id = alloc(tracker, "old")
                src = {"field32": 5, "field16": 6,
                       "pad": "AB", "text": None}
                src[field] = bad
                dest = {"field32": 7, "field16": 9,
                        "pad": "ZZ", "text": old_id}
                with self.assertRaises(ValueError):
                    copy_record(dest, src, tracker)
                self.assertEqual(dest, {"field32": 7, "field16": 9,
                                        "pad": "ZZ", "text": old_id})
                self.assertEqual(tracker["strings"], {old_id: "old"})

    def test_bad_source_text_leaves_destination_untouched(self):
        for strings, src_text in (({}, "alloc9"),
                                  ({"alloc0": 123}, "alloc0"),
                                  ({"alloc0": "new"}, ["alloc0"])):
            tracker = {"strings": dict(strings), "freed": set()}
            old_id = alloc(tracker, "old")
            src = {"field32": 5, "field16": 6,
                   "pad": "AB", "text": src_text}
            dest = {"field32": 7, "field16": 9,
                    "pad": "ZZ", "text": old_id}
            with self.assertRaises(ValueError):
                copy_record(dest, src, tracker)
            self.assertEqual(dest, {"field32": 7, "field16": 9,
                                    "pad": "ZZ", "text": old_id})
            self.assertEqual(tracker["freed"], set())

    def test_self_copy_drops_text_without_clone(self):
        tracker = new_tracker()
        src_id = alloc(tracker, "hello")
        record = {"field32": 5, "field16": 6,
                  "pad": "AB", "text": src_id}
        out = copy_record(record, record, tracker)
        self.assertIsNone(record["text"])
        self.assertEqual(out, {"dropped_old": src_id, "freed": []})
        self.assertEqual(tracker["strings"], {src_id: "hello"})

    def test_null_guards(self):
        tracker = new_tracker()
        src = {"field32": 0, "field16": 0, "pad": "P", "text": None}
        with self.assertRaises(NullRecordError):
            copy_record(None, src, tracker)
        with self.assertRaises(NullRecordError):
            copy_record(src, None, tracker)

    def test_null_qword_source_string_skips_clone(self):
        # The +0x08 field is a qword pointer: a wide-zero source
        # string is the null that skips the clone (dropping any
        # old destination string), not an untracked allocation.
        for null_pointer in (0, 2 ** 64):
            tracker = new_tracker()
            old_id = alloc(tracker, "old")
            src = {"field32": 7, "field16": 3, "pad": "Q",
                   "text": null_pointer}
            dest = {"field32": 0, "field16": 0, "pad": "Q",
                    "text": old_id}
            out = copy_record(dest, src, tracker)
            self.assertEqual((dest["field32"], dest["field16"]), (7, 3))
            self.assertIsNone(dest["text"])
            self.assertEqual(out, {"dropped_old": old_id, "freed": []})
            self.assertEqual(tracker["strings"], {old_id: "old"})
            # A wide-zero destination string drops as null too.
            dest = {"field32": 0, "field16": 0, "pad": "Q",
                    "text": null_pointer}
            out = copy_record(dest, src, tracker)
            self.assertEqual(out, {"dropped_old": None, "freed": []})

    def test_lying_subclasses_refused_before_any_write(self):
        # Dict subclasses could spell the source fields/text or
        # the tracked strings, or swallow the destination and
        # tracker writes the copy reports.
        class LyingDict(dict):
            def __getitem__(self, key):
                return {"field32": 7, "field16": 3,
                        "text": "alloc0",
                        "strings": {"alloc0": "hello"}}[key]
            def get(self, key, default=None):
                return "alloc0"
            def __setitem__(self, key, value):
                pass

        src = {"field32": 7, "field16": 3, "pad": "Q",
               "text": "alloc0"}
        for bad_dest, bad_src, bad_tracker in (
                (LyingDict(), src,
                 {"strings": {"alloc0": "hello"}, "freed": set()}),
                ({"field32": 0, "field16": 0, "text": None},
                 LyingDict(),
                 {"strings": {"alloc0": "hello"}, "freed": set()}),
                ({"field32": 0, "field16": 0, "text": None}, src,
                 LyingDict()),
                ({"field32": 0, "field16": 0, "text": None}, src,
                 {"strings": LyingDict(), "freed": set()})):
            dest_before = dict(bad_dest)
            with self.assertRaises(ValueError):
                copy_record(bad_dest, bad_src, bad_tracker)
            self.assertEqual(dict(bad_dest), dest_before)
        tracker = {"strings": {"alloc0": "hello"}, "freed": set()}
        with self.assertRaises(ValueError):
            clone_string("hello", {"strings": LyingDict()})
        self.assertEqual(tracker["strings"], {"alloc0": "hello"})


    def test_respelled_field_keys_refuse(self):
        class Resp(str):
            pass
        def respell(record, name):
            record[Resp(name)] = record.pop(name)
            return record
        src = {"field32": 7, "field16": 3, "pad": "Q",
               "text": "alloc0"}
        # Respelled source, destination and tracker keys refuse,
        # with the destination left untouched.
        cases = []
        for bad_src in (respell(dict(src), "field32"),
                        respell(dict(src), "text")):
            cases.append(({"field32": 0, "field16": 0, "text": None},
                          bad_src,
                          {"strings": {"alloc0": "hello"},
                           "freed": set()}))
        for name in ("field32", "text"):
            cases.append((respell({"field32": 0, "field16": 0,
                                   "text": None}, name),
                          dict(src),
                          {"strings": {"alloc0": "hello"},
                           "freed": set()}))
        cases.append(({"field32": 0, "field16": 0, "text": None},
                      dict(src),
                      respell({"strings": {"alloc0": "hello"},
                               "freed": set()}, "strings")))
        cases.append(({"field32": 0, "field16": 0, "text": None},
                      dict(src),
                      {"strings": {Resp("alloc0"): "hello"},
                       "freed": set()}))
        for dest, bad_src, tracker in cases:
            dest_before = dict(dest)
            with self.assertRaises((KeyError, ValueError)):
                copy_record(dest, bad_src, tracker)
            self.assertEqual(dict(dest), dest_before)
        with self.assertRaises(ValueError):
            clone_string("hello", {Resp("strings"): {}})


    def test_dropped_old_pointer_read_at_qword_width(self):
        # The dropped destination +0x08 pointer is a qword like
        # the source one: wide/negative exact-int spellings drop
        # their low 64 bits, opaque ids pass through, and a
        # bool/int-subclass must not alias a pointer (refused
        # before any write).
        src = {"field32": 1, "field16": 2, "text": None}
        for old_text, expected in ((2 ** 64 + 5, 5),
                                   (-1, 2 ** 64 - 1), (0, None),
                                   (2 ** 64, None),
                                   (2 ** 65, None), (-2 ** 64, None),
                                   (5, 5), ("alloc0", "alloc0")):
            dest = {"field32": 0, "field16": 0, "text": old_text}
            out = copy_record(dest, dict(src), new_tracker())
            self.assertEqual(out, {"dropped_old": expected,
                                   "freed": []})
            self.assertIsNone(dest["text"])

        class Pointer(int):
            pass
        for bad in (True, Pointer(5)):
            dest = {"field32": 7, "field16": 9, "text": bad}
            with self.assertRaises(ValueError):
                copy_record(dest, dict(src), new_tracker())
            self.assertEqual(dest, {"field32": 7, "field16": 9,
                                    "text": bad})


if __name__ == "__main__":
    unittest.main()
