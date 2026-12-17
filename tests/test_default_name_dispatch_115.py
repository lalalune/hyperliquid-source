"""RE-001 #3906. Model checks for #115 matcher and default-name branches."""
import unittest

from tools import default_name_115 as names


class DefaultDispatch(unittest.TestCase):
    def test_matcher_fallback(self):
        for kind in (1, 2, 3):
            for data in (b"", b"custom", b"nullper", b"abc\0def"):
                candidate = (data, len(data))
                self.assertTrue(names.matcher_wrapper_decision(0, kind, candidate, candidate))
                self.assertFalse(names.matcher_wrapper_decision(0, kind, candidate, (b"x", 1)))
        for kind in (2, 3):
            self.assertTrue(names.matcher_wrapper_decision(256, kind + 2**32, (b"nullptr", 7), None))
        for kind in (0, 4, 2**32, -1):
            self.assertFalse(names.matcher_wrapper_decision(None, kind, None, None))
        self.assertFalse(names.matcher_wrapper_decision(257, 2, None, None))

    def test_reached_reads(self):
        for kind in (1, 2, 3):
            decide = names.matcher_wrapper_decision
            self.assertTrue(decide(0, kind, (None, 0), (2**64, 0)))
            self.assertFalse(decide(0, kind, (None, 3), (None, 4)))
            for bad in (None, 0, 2**64, b"abc"):
                with self.assertRaises((TypeError, ValueError)):
                    decide(0, kind, (bad, 7), (bad, 7))
        self.assertFalse(names.is_default_name(None, 8))
        with self.assertRaises((TypeError, ValueError)):
            names.find_entry_default_check(7, None)

    def test_map_read_order(self):
        self.assertIsNone(names.map_find_name([], None, 7))
        for size in (1, 20, 21):
            entries = [names.MapEntry(bytes([i]), (b"value", 5)) for i in range(size - 1)]
            empty = names.MapEntry(b"", None)
            entries.append(empty)
            self.assertIs(names.map_find_name(entries, (None, 0), 7), empty)
            if size == 20:
                self.assertIsNone(names.map_find_name(entries, (None, 2), 7))
                with self.assertRaises((TypeError, ValueError)):
                    names.map_find_name(entries, (None, 1), 7)

    def test_null_qword_presence_and_zero_length(self):
        self.assertTrue(names.SsoString(None, 0, b"") == names.SsoString(0, 0, b""),
              "zero-length null _M_p spellings are equal")
        self.assertTrue(names.SsoString(0, 0, b"") == names.SsoString(2 ** 64, 0, b""),
              "zero-length wrapped null _M_p is equal")
        self.assertTrue(names.map_find_name([names.MapEntry(b"a", (b"a", 1))], (None, 0), 7)
              is None, "zero-length null key ptr misses the map")
        self.assertTrue(names.matcher_wrapper_decision(0, 3, (None, 0), (2 ** 64, 0)),
              "zero-length null candidate matches empty matcher name")
        self.assertEqual(names.resolver_host_decision(2 ** 64, False, b"r"),
           ("assign_default", None), "wrapped null delegate assigns default")
        kw = dict(kind_ac=1, kind_a8=0x15, holder_present=True,
                  wrapper_result=True, lookup_record=(b"custom", 6),
                  flag_ah=0x08, base_entry=None,
                  candidate_name=(b"custom", 6), arg5_present=True)
        self.assertEqual(names.twin_decision(True, **{**kw, "lookup_record": 0}),
           (1, None, False), "null-qword lookup record returns 1")
        self.assertEqual(names.twin_decision(False, **{**kw, "lookup_record": 2 ** 64}),
           (1, None, True), "wrapped null lookup record returns 1 cleared")
        self.assertEqual(names.twin_decision(True, **{**kw, "base_entry": 0}),
           (0, (b"custom", 6), False), "null-qword base entry is absent")
        self.assertEqual(names.twin_decision(True, **{**kw, "base_entry": 2 ** 64}),
           (0, (b"custom", 6), False), "wrapped null base entry is absent")
        self.assertEqual(names.twin_decision(True, **{**kw, "holder_present": 2 ** 64}),
           (1, None, False), "wrapped null holder returns 1")
        self.assertEqual(names.twin_decision(True, **{**kw, "arg5_present": 2 ** 64,
                                    "base_entry": (b"x", 1)}),
           (0, (b"custom", 6), False), "wrapped null arg5 skips base check")
        # Lazy twin evaluation: inputs the target has not read yet must
        # not be observable on early-return paths.
        class Unread:
            def __bool__(self):
                raise AssertionError("unread input evaluated")
        self.assertEqual(names.twin_decision(False, **{**kw, "kind_ac": 99,
                                     "holder_present": Unread(),
                                     "arg5_present": Unread()}),
           (0, None, False), "kind_ac early return reads neither holder nor arg5")
        self.assertEqual(names.twin_decision(True, **{**kw, "kind_a8": 0x10,
                                    "holder_present": Unread(),
                                    "arg5_present": Unread()}),
           (1, None, False), "kind_a8 early return reads neither holder nor arg5")
        for fn in (lambda: names.create_host_decision(None, 15),
                   lambda: names.is_default_name(None, 7),
                   lambda: names.string_equal((None, 7), (b"nullptr", 7))):
            with self.assertRaises(TypeError):
                fn()

    def test_real_pointer_branches(self):
        def twin(ok=True, **overrides):
            kw = dict(kind_ac=1, kind_a8=0x15, holder_present=True,
                      wrapper_result=True, lookup_record=(b"custom", 6),
                      flag_ah=8, base_entry=None, candidate_name=(b"custom", 6),
                      arg5_present=True)
            return names.twin_decision(ok, **(kw | overrides))

        assign = (0, (b"custom", 6), False)
        skip = (1, None, False)
        self.assertEqual(twin(kind_a8=2**32 + 21), assign)
        self.assertEqual(twin(False, kind_ac=2**32 + 3, wrapper_result=False), (0, None, False))
        self.assertEqual(twin(False, kind_ac=0, holder_present=object(),
                              arg5_present=None, kind_a8=None), (0, None, False))
        for null in (None, 0, 2**64, -(2**64)):
            self.assertEqual(names.resolver_host_decision(null, False), ("assign_default", None))
            self.assertEqual(twin(lookup_record=null), skip)
            self.assertEqual(twin(False, lookup_record=null), (1, None, True))
            self.assertEqual(twin(holder_present=null), skip)
            self.assertEqual(twin(arg5_present=null, flag_ah=None), assign)
            for flags in range(16):
                self.assertEqual(twin(flag_ah=flags, base_entry=null),
                                 assign if flags & 14 else skip)
                self.assertEqual(twin(flag_ah=flags, base_entry=2**64 + 1), skip)


if __name__ == "__main__":
    unittest.main()
