"""Identity tests for the validated v0 reader in map_probe_symbols.

The portable form may erase only what the v0 grammar places: crate-root
disambiguators and backref offsets.  The same byte patterns inside a
length-prefixed identifier are part of the symbol's identity, and a
name claiming the v0 form that does not parse completely is refused
rather than partially rewritten or silently left alone.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from map_probe_symbols import portable_name, portable_packet

# A pinned map-drop record symbol, verbatim from
# research/work-items/RE-001-i3929-json-map-row48/records.json.
REAL = (
    "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtB4_6result6Result"
    "INtNvCs6GoKk7hLUWV_3app4main5L1MapAyj3_TINtNtCslNYArtu3iFV_5alloc"
    "3vec3VecNtNtB1L_6string6StringEyEENtNtCs2pq7AdFXH5Y_9rmp_serde"
    "6decode5ErrorEEB17_"
)
REAL_PORTABLE = (
    "_RINvNtC#4core3ptr13drop_in_placeINtNtB5_6result6Result"
    "INtNvC#3app4main5L1MapAyj3_TINtNtC#5alloc3vec3VecNtNtB86_"
    "6string6StringEyEENtNtC#9rmp_serde6decode5ErrorEEB58_"
)


class PortableNameIdentity(unittest.TestCase):
    def test_real_and_grammar_positive_controls(self):
        cases = {
            REAL: REAL_PORTABLE,
            "_RCsabc_3appB5_": "_RC#3appB2_",
            "_RCsabcdef_3appB8_": "_RC#3appB2_",
            ".text._RCsabc_3app": ".text._RC#3app",
            ".rodata._RCsabc_3app": ".rodata._RC#3app",
            "_RC#3app": "_RC#3app",  # already portable
            "_RNvMs_Csabc_3appNtB4_3Foo4main":
                "_RNvMs_C#3appNtB5_3Foo4main",
            "_RNvXs_Csabc_3appNtB4_3FooNtB4_3Bar4dropCsxyz_3app":
                "_RNvXs_C#3appNtB5_3FooNtB5_3Bar4dropC#3app",
            "_RINvCsabc_3app4mainL_Kj3_RL_hQyPpFvEuhDNTB2_3FooEL_E":
                "_RINvC#3app4mainL_Kj3_RL_hQyPpFvEuhDNTB3_3FooEL_E",
            "_RINvCsabc_3app4mainFG_UKCvhEuhE":
                "_RINvC#3app4mainFG_UKCvhEuhE",
            # Spellings a token scan missed: long disambiguator,
            # unicode crate name, vendor suffix.
            "_RCsabcdefghijkl_3app": "_RC#3app",
            "_RCsabc_u6héllo": "_RC#u6héllo",
            "_RCsabc_4__app": "_RC#4__app",
            "_RCsabc_3app.llvm.9d3f": "_RC#3app",
            # Not v0 claims: returned unchanged.
            "sdallocx": "sdallocx",
            "_Unwind_Resume": "_Unwind_Resume",
            ".rodata.str1.1": ".rodata.str1.1",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(portable_name(name), expected)

    def test_crate_id_change_still_compares_equal(self):
        self.assertEqual(portable_name("_RCsabc_3appB5_"),
                         portable_name("_RCsabcdef_3appB8_"))
        self.assertNotEqual(portable_name("_RCsabc_3appB5_"),
                            portable_name("_RCsabcdef_3libB8_"))

    def test_identifier_bytes_are_identity(self):
        # Cs..._ and B..._ inside a length-prefixed identifier are the
        # function's name, not a disambiguator or a backref: distinct
        # names stay distinct and valid names do not crash.
        cases = {
            "_RNvCsabc_3app9xCsxyz_3y": "_RNvC#3app9xCsxyz_3y",
            "_RNvCsabc_3app9xCsabc_3y": "_RNvC#3app9xCsabc_3y",
            "_RNvCsabc_3app4aB_c": "_RNvC#3app4aB_c",
            "_RNvCsabc_3app6abB5_c": "_RNvC#3app6abB5_c",
            "_RNvCsabc_3app4a$LT": "_RNvC#3app4a$LT",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(portable_name(name), expected)
        self.assertNotEqual(
            portable_name("_RNvCsabc_3app9xCsxyz_3y"),
            portable_name("_RNvCsabc_3app9xCsabc_3y"))

    def test_long_backref_is_respelled(self):
        # A backref target past offset 3905 needs three base-62 digits.
        digits = ("0123456789abcdefghijklmnopqrstuvwxyz"
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZ")

        def encode(value):
            value -= 1
            out = ""
            while value:
                out = digits[value % 62] + out
                value //= 62
            return out or "0"

        head = "_RINvCsabc_3app"
        long_id = "4000" + "x" * 4000
        arg = "NtCsxyz_3lib3Bar"
        target = len(head + long_id) - len("_R")
        name = head + long_id + arg + "E" + "B" + encode(target) + "_"
        self.assertTrue(portable_name(name).endswith("EB4013_"))

    def test_malformed_v0_claims_are_refused(self):
        for name in (
            "_R",
            "_Rgarbage!!!",
            "_RCsabc_3app trailing",
            "_RCsabc_3app.llvm.Csxyz_3 trailing",
            "_RB_",                      # backref with no target
            "_RINvCsabc_3app4mainB4_E",  # target inside a disambiguator
            "_RINvCsabc_3app4mainBz_E",  # forward backref
            "_RCsabc_03app",             # non-canonical decimal
            "_RCs0abc_3app",             # non-canonical base-62
            "_RCsabc_3ap",               # truncated identifier
            "_RCsabc_3_app",             # separator before a letter
            "_RINvCsabc_3app",           # nested path without identifier
            "_RINvCsabc_3app4main",      # unterminated generic arguments
            "_RNvCsabc_3app4main5extra",  # trailing identifier
        ):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    portable_name(name)

    def test_exact_types(self):
        class Name(str):
            pass

        class Packet(bytes):
            pass

        for bad in (123, None, b"_RCsabc_3app", Name("_RCsabc_3app")):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    portable_name(bad)
        for bad in (123, None, '{"s":"_RCsabc_3app"}',
                    bytearray(b'{"s":"_RCsabc_3app"}'),
                    Packet(b'{"s":"_RCsabc_3app"}')):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    portable_packet(bad)

    def test_packet_rewrites_only_complete_quoted_names(self):
        packet = (b'{"symbol":"_RCsabc_3app.llvm.9",'
                  b'"other":"_RNvCsabc_3app4a$LT",'
                  b'"data":"_RB_",'
                  b'"plain":"sdallocx","offset":37}')
        self.assertEqual(
            portable_packet(packet),
            b'{"symbol":"_RC#3app",'
            b'"other":"_RNvC#3app4a$LT",'
            b'"data":"_RB_",'
            b'"plain":"sdallocx","offset":37}')
        # A quoted string claiming v0 that does not parse is data:
        # kept byte for byte, never made equal to a different string.
        self.assertNotEqual(portable_packet(b'"_Rgarbage"'),
                            portable_packet(b'"_Rother"'))
        # Crate-id change across a whole packet still compares equal.
        self.assertEqual(
            portable_packet(b'{"s":"_RCsabc_3appB5_"}'),
            portable_packet(b'{"s":"_RCsabcdef_3appB8_"}'))


if __name__ == "__main__":
    unittest.main()
