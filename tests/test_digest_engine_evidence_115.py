"""Evidence/census validation for digest vote-insert + engine tag (#115)."""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import digest_quorum_vote_insert_115 as dq
import engine_tag_counter_115 as et


class TestDigestCensusValidation(unittest.TestCase):
    def test_empty_wanted_is_empty_census(self):
        self.assertEqual(dq.call_sites(b"", set()), {})

    def test_non_address_targets_refused(self):
        for target in (-1, 1 << 64):
            with self.assertRaises(ValueError):
                dq.call_sites(b"", {target})

    def test_torn_relocation_section_refused(self):
        fake = types.ModuleType("elf_index")
        for sec in ({"type": 4, "offset": 0, "size": 25},
                    {"type": 4, "offset": 8, "size": 24},
                    {"type": 4, "offset": -24, "size": 24},
                    {"type": 4},
                    {"offset": 0, "size": 24}):
            fake.sections = lambda data, sec=sec: [sec]
            old = sys.modules.get("elf_index")
            sys.modules["elf_index"] = fake
            try:
                with self.assertRaises(ValueError):
                    dq.relocations(b"\x00" * 24)
            finally:
                if old is None:
                    sys.modules.pop("elf_index", None)
                else:
                    sys.modules["elf_index"] = old

    def test_wellformed_relocation_section_still_read(self):
        import struct
        fake = types.ModuleType("elf_index")
        fake.sections = lambda data: [{"type": 4, "offset": 0, "size": 24},
                                      {"type": 1, "offset": 0, "size": 3}]
        old = sys.modules.get("elf_index")
        sys.modules["elf_index"] = fake
        try:
            data = struct.pack("<QQq", 0x1000, 8, 0x2000)
            self.assertEqual(dq.relocations(data), {0x1000: 0x2000})
        finally:
            if old is None:
                sys.modules.pop("elf_index", None)
            else:
                sys.modules["elf_index"] = old

    def test_duplicate_or_inverted_fde_refused(self):
        for fdes in ([{"start": 1, "end": 2}, {"start": 1, "end": 3}],
                     [{"start": 2, "end": 2}],
                     [{"start": 3, "end": 2}]):
            with self.assertRaisesRegex(ValueError, "fde record"):
                dq.bind(b"", fdes)


class TestEngineRenderValidation(unittest.TestCase):
    def test_measured_threshold_still_renders(self):
        out = et.render({"slow_lock_gate": {"threshold_s": 3.0}})
        self.assertIn(b'"threshold_s": 3.0', out)

    def test_float_elsewhere_refused(self):
        for result in ({"x": 1.5},
                       {"slow_lock_gate": {"threshold_s": 1.5}},
                       {"slow_lock_gate": {"other": 3.0}}):
            with self.assertRaises(ValueError):
                et.render(result)

    def test_surrogate_text_refused(self):
        for result in ({"x": "\ud800"}, {"\ud800": 1},
                       {"x": ["ok", "\udfff"]}):
            with self.assertRaises(ValueError):
                et.render(result)

    def test_plain_evidence_still_renders(self):
        self.assertEqual(et.render({"a": [1, True, None, "x"]}),
                         b'{\n  "a": [\n    1,\n    true,\n'
                         b'    null,\n    "x"\n  ]\n}\n')


if __name__ == "__main__":
    unittest.main()
