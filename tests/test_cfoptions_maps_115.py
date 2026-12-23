"""Tests for tools.cfoptions_maps_115 (RE-001-cfoptions-maps-115).

Every expectation is a value the static initializer 0x6089b50 writes
into the five OptionTypeInfo maps of node #115 (see the packet
records.json); the tests exercise the behaviour end-to-end -- parse a
section through the model to stored values and serialize it back --
rather than pinning constants alone.
"""

import pytest

from tools.cfoptions_maps_115 import (
    ENTRIES,
    MAPS,
    aliases_for_offset,
    ignored_entries,
    lookup,
    map_entries,
    parse_section,
    serialize_section,
)

EXPECTED_COUNTS = {
    "CompressionOptions": 9,
    "CompactionOptionsFIFO": 4,
    "CompactionOptionsUniversal": 8,
    "MutableCFOptions": 62,
    "ImmutableCFOptions": 31,
}

EXPECTED_GLOBALS = {
    "CompressionOptions": "0x6506be0",
    "CompactionOptionsFIFO": "0x6506ba0",
    "CompactionOptionsUniversal": "0x6506b60",
    "MutableCFOptions": "0x6506b20",
    "ImmutableCFOptions": "0x6506ae0",
}


def test_five_maps_with_expected_counts_and_globals():
    assert set(MAPS) == set(EXPECTED_COUNTS)
    assert len(ENTRIES) == 114
    for name, count in EXPECTED_COUNTS.items():
        assert MAPS[name] == EXPECTED_GLOBALS[name]
        assert len(map_entries(name)) == count


def test_every_entry_has_offset_type_verification_flags():
    for (map_name, name), entry in ENTRIES.items():
        assert isinstance(entry["offset"], int) and entry["offset"] >= 0
        assert entry["type"] in range(27)
        assert entry["verification"] in (0, 1, 2, 3, 4, 5)
        assert isinstance(entry["flags"], int) and entry["flags"] >= 0


def test_mutable_immutable_split():
    # A key valid in one map is absent from the other: the split the
    # consumer 0x6086e00 proves by serializing each map under its own
    # section literal.
    assert lookup("MutableCFOptions", "write_buffer_size") is not None
    assert lookup("ImmutableCFOptions", "write_buffer_size") is None
    assert lookup("ImmutableCFOptions", "compaction_style") is not None
    assert lookup("MutableCFOptions", "compaction_style") is None
    assert lookup("MutableCFOptions", "disable_auto_compactions") is not None
    assert lookup("ImmutableCFOptions", "disable_auto_compactions") is None


def test_each_map_first_entry_is_its_struct_offset_zero():
    # A genuine first field (verification 0), not an ignored entry.
    for map_name, name in [
        ("CompressionOptions", "window_bits"),
        ("CompactionOptionsFIFO", "max_table_files_size"),
        ("CompactionOptionsUniversal", "size_ratio"),
        ("MutableCFOptions", "write_buffer_size"),
        ("ImmutableCFOptions", "compaction_style"),
    ]:
        entry = lookup(map_name, name)
        assert entry["offset"] == 0
        assert entry["verification"] == 0


def test_fifo_field_order_and_ttl_ignored():
    fifo = lookup("CompactionOptionsFIFO", "max_table_files_size")
    assert fifo["offset"] == 0 and fifo["type"] == 7
    assert lookup("CompactionOptionsFIFO", "allow_compaction")["offset"] == 8
    assert lookup("CompactionOptionsFIFO", "age_for_warm")["offset"] == 16
    ttl = lookup("CompactionOptionsFIFO", "ttl")
    assert ttl["verification"] == 4 and ttl["offset"] == 0
    # ttl is accepted and ignored: it parses but stores nothing.
    values, ignored = parse_section(
        "CompactionOptionsFIFO",
        "max_table_files_size=1073741824\nallow_compaction=true\n"
        "age_for_warm=3600\nttl=3600\n")
    assert values == {"max_table_files_size": 1073741824,
                      "allow_compaction": True, "age_for_warm": 3600}
    assert ignored == ["ttl"]
    assert "ttl" not in serialize_section("CompactionOptionsFIFO", values)


def test_verification_four_entries_never_store():
    # All 19 verification-4 entries parse but hold no value, in both
    # maps that have them.
    for map_name in ("MutableCFOptions", "ImmutableCFOptions"):
        ignored = ignored_entries(map_name)
        assert ignored
        text = "".join(f"{e['name']}=1\n" for e in ignored)
        values, dropped = parse_section(map_name, text)
        assert values == {}
        assert sorted(dropped) == sorted(e["name"] for e in ignored)
    total = sum(len(ignored_entries(m)) for m in MAPS)
    assert total == 19


def test_table_factory_and_memtable_factory_aliases():
    # Three names, one field at ImmutableCFOptions+0x78, with
    # different verification/flags; two names at +0x68.
    assert aliases_for_offset("ImmutableCFOptions", 0x78) == [
        "block_based_table_factory", "plain_table_factory",
        "table_factory"]
    assert aliases_for_offset("ImmutableCFOptions", 0x68) == [
        "memtable", "memtable_factory"]
    assert lookup("ImmutableCFOptions", "table_factory")["verification"] == 1
    assert lookup("ImmutableCFOptions",
                  "block_based_table_factory")["verification"] == 5
    assert lookup("ImmutableCFOptions", "table_factory")["flags"] == 0xC402
    assert lookup("ImmutableCFOptions",
                  "plain_table_factory")["flags"] == 0x402


def test_nested_entries_route_to_sub_maps():
    fifo = lookup("MutableCFOptions", "compaction_options_fifo")
    assert fifo["type"] == 19 and fifo["sub_map"] == "CompactionOptionsFIFO"
    assert fifo["offset"] == 0xD8
    universal = lookup("MutableCFOptions", "compaction_options_universal")
    assert universal["sub_map"] == "CompactionOptionsUniversal"
    assert universal["offset"] == 0xF0
    opts = lookup("MutableCFOptions", "compression_opts")
    assert opts["sub_map"] == "CompressionOptions"
    assert opts["offset"] == 0x158 and opts["flags"] == 0x101
    bottom = lookup("MutableCFOptions", "bottommost_compression_opts")
    assert bottom["sub_map"] == "CompressionOptions"
    assert bottom["offset"] == 0x188


def test_nested_section_round_trip():
    # Lexicographic key order, as the std::map serializer emits it.
    text = (
        "[compaction_options_fifo]\n"
        "allow_compaction=true\n"
        "max_table_files_size=1073741824\n"
        "[compression_opts]\n"
        "level=6\n"
        "window_bits=15\n"
        "disable_auto_compactions=true\n"
        "write_buffer_size=67108864\n")
    values, ignored = parse_section("MutableCFOptions", text)
    assert ignored == []
    assert values["write_buffer_size"] == 67108864
    assert values["disable_auto_compactions"] is True
    assert values["compression_opts"] == {"window_bits": 15, "level": 6}
    assert values["compaction_options_fifo"] == {
        "max_table_files_size": 1073741824, "allow_compaction": True}
    assert serialize_section("MutableCFOptions", values) == text
    # And the same section parses when the top-level keys come first.
    values2, ignored2 = parse_section(
        "MutableCFOptions",
        "write_buffer_size=67108864\n"
        "disable_auto_compactions=true\n"
        "[compaction_options_fifo]\n"
        "max_table_files_size=1073741824\n"
        "allow_compaction=true\n"
        "[compression_opts]\n"
        "window_bits=15\n"
        "level=6\n")
    assert values2 == values and ignored2 == []


def test_named_enum_parse_and_serialize():
    values, ignored = parse_section(
        "MutableCFOptions",
        "compression=kZSTD\nbottommost_compression=kDisableCompressionOption\n")
    assert ignored == []
    assert values["compression"] == 7
    assert values["bottommost_compression"] == 255
    # The CompressionType anomaly from #4239 round-trips.
    assert serialize_section("MutableCFOptions", values) == (
        "bottommost_compression=kDisableCompressionOption\n"
        "compression=kZSTD\n")
    values, _ = parse_section("ImmutableCFOptions",
                              "compaction_style=kCompactionStyleFIFO\n")
    assert values["compaction_style"] == 2
    with pytest.raises(ValueError):
        parse_section("MutableCFOptions", "compression=kNoSuchType\n")


def test_prepopulate_blob_cache_resolves_to_mutable_map():
    # The first open unknown of #4239: PrepopulateBlobCache lives in
    # MutableCFOptions (offset 0x144, type 18 enum), not in the
    # DBOptions maps.
    entry = lookup("MutableCFOptions", "prepopulate_blob_cache")
    assert entry is not None
    assert entry["offset"] == 0x144 and entry["type"] == 18
    assert entry["verification"] == 0 and entry["flags"] == 0x100
    assert lookup("ImmutableCFOptions", "prepopulate_blob_cache") is None
    values, _ = parse_section("MutableCFOptions",
                              "prepopulate_blob_cache=kFlushOnly\n")
    assert values["prepopulate_blob_cache"] == 1


def test_vector_entries():
    additional = lookup("MutableCFOptions",
                        "max_bytes_for_level_multiplier_additional")
    assert additional["type"] == 20 and additional["offset"] == 0xC0
    per_level = lookup("MutableCFOptions", "compression_per_level")
    assert per_level["type"] == 20 and per_level["offset"] == 0x1C8
    values, _ = parse_section(
        "MutableCFOptions",
        "max_bytes_for_level_multiplier_additional=1:2:3\n")
    assert values["max_bytes_for_level_multiplier_additional"] == [
        "1", "2", "3"]


def test_unknown_key_is_rejected():
    with pytest.raises(KeyError):
        parse_section("MutableCFOptions", "no_such_option=1\n")
    with pytest.raises(KeyError):
        parse_section("MutableCFOptions", "[no_such_section]\nlevel=1\n")
    with pytest.raises(KeyError):
        parse_section("ImmutableCFOptions", "write_buffer_size=1\n")


def test_round_trip_mutable_section():
    text = (
        "compression=kSnappyCompression\n"
        "disable_auto_compactions=false\n"
        "max_write_buffer_number=3\n"
        "write_buffer_size=67108864\n")
    values, ignored = parse_section("MutableCFOptions", text)
    assert ignored == []
    assert serialize_section("MutableCFOptions", values) == text


def test_native_width_parse_and_emit():
    values, _ = parse_section(
        "CompressionOptions",
        "window_bits=2097152K\n"
        "level=-2147483648\n"
        "parallel_threads=4294967295\n"
        "max_dict_buffer_bytes=-1\n"
        "enabled=1\n")
    assert values == {"window_bits": -2147483648, "level": -2147483648,
                      "parallel_threads": 4294967295,
                      "max_dict_buffer_bytes": (1 << 64) - 1, "enabled": True}
    text = serialize_section(
        "CompressionOptions",
        {"window_bits": 2 ** 32 + 5, "enabled": 256,
         "max_dict_buffer_bytes": -1})
    assert text == ("enabled=false\n"
                    "max_dict_buffer_bytes=18446744073709551615\n"
                    "window_bits=5\n")
    ignored_values, ignored = parse_section(
        "CompactionOptionsFIFO", "ttl=not-a-number\n")
    assert ignored_values == {} and ignored == ["ttl"]
    assert serialize_section(
        "CompactionOptionsFIFO", {"ttl": "unread"}) == ""


@pytest.mark.parametrize("line", [
    "window_bits=4294967297", "level=-2147483649", "parallel_threads=-1",
    "parallel_threads=4G", "max_dict_buffer_bytes=18446744073709551621",
    "enabled=true\x00x",
])
def test_bad_text_never_reaches_the_width_limited_store(line):
    with pytest.raises(ValueError):
        parse_section("CompressionOptions", line)


def test_kind_three_uses_signed_qword_in_both_directions():
    section = "ImmutableCFOptions"
    key = "max_write_buffer_size_to_maintain"
    assert lookup(section, key)["type"] == 3
    assert parse_section(section, key + "=-1") == ({key: -1}, [])
    assert serialize_section(section, {key: (1 << 64) - 1}) == key + "=-1\n"
    assert serialize_section(section, {key: 1 << 63}) == key + "=-9223372036854775808\n"
    with pytest.raises(ValueError):
        parse_section(section, key + "=9223372036854775808")


def test_invalid_stored_fields():
    for name, value in (("enabled", 1.0), ("window_bits", True),
                        ("parallel_threads", "5"), ("max_dict_buffer_bytes", 0.0)):
        with pytest.raises(ValueError):
            serialize_section("CompressionOptions", {name: value})


def test_native_width_decimal_bounds():
    values, _ = parse_section(
        "CompressionOptions",
        "window_bits=2147483647\n"
        "level=-2147483648\n"
        "parallel_threads=4294967295\n"
        "max_dict_buffer_bytes=18446744073709551615\n")
    assert values == {"window_bits": 2147483647, "level": -2147483648,
                      "parallel_threads": 4294967295,
                      "max_dict_buffer_bytes": 18446744073709551615}
    text = serialize_section(
        "CompressionOptions",
        {"window_bits": 2 ** 32 + 5, "enabled": 256,
         "max_dict_buffer_bytes": -1})
    assert text == ("enabled=false\n"
                    "max_dict_buffer_bytes=18446744073709551615\n"
                    "window_bits=5\n")
    ignored_values, ignored = parse_section(
        "CompactionOptionsFIFO", "ttl=not-a-number\n")
    assert ignored_values == {} and ignored == ["ttl"]
    assert serialize_section(
        "CompactionOptionsFIFO", {"ttl": "unread"}) == ""


@pytest.mark.parametrize("option", [
    "window_bits=4294967297", "level=-2147483649", "level=2147483648",
    "parallel_threads=-1", "parallel_threads=4294967296",
    "max_dict_buffer_bytes=18446744073709551621",
    "max_dict_buffer_bytes=-18446744073709551616",
    "parallel_threads=4G", "window_bits=2147483648K", "level=bad",
])
def test_parse_range_checks_precede_the_store(option):
    with pytest.raises(ValueError):
        parse_section("CompressionOptions", option)


def test_type_3_is_signed_in_both_dispatch_tables():
    key = "max_write_buffer_size_to_maintain"
    section = "ImmutableCFOptions"
    for value in (-1, -(1 << 63), (1 << 63) - 1):
        text = f"{key}={value}\n"
        assert parse_section(section, text) == ({key: value}, [])
        assert serialize_section(section, {key: value & ((1 << 64) - 1)}) == text
    for value in (1 << 63, -(1 << 63) - 1):
        with pytest.raises(ValueError):
            parse_section(section, f"{key}={value}")


def test_suffix_width_and_unsigned_negation():
    values, _ = parse_section(
        "CompressionOptions", "window_bits=2G\nlevel=1T\n"
        "parallel_threads=3g\nmax_dict_buffer_bytes=-1\n")
    assert values == {"window_bits": -(1 << 31), "level": 1,
                      "parallel_threads": 3 << 30,
                      "max_dict_buffer_bytes": (1 << 64) - 1}
    assert parse_section("CompactionOptionsFIFO", "max_table_files_size=2t")[0] == {
        "max_table_files_size": 2 << 40}
    with pytest.raises(ValueError):
        parse_section("CompactionOptionsUniversal", "size_ratio=4G")
    with pytest.raises(ValueError):
        serialize_section("CompressionOptions", {"window_bits": True})


@pytest.mark.parametrize("section,line", [
    ("ImmutableCFOptions", "comparator=5"),
    ("ImmutableCFOptions", "blob_cache=1_0"),
    ("MutableCFOptions", "prefix_extractor=7"),
    ("MutableCFOptions", "compaction_options_fifo=3"),
])
def test_struct_entries_have_no_scalar_parse(section, line):
    # Struct (19/22) and shared-ptr (26) entries route through a
    # section header or a custom parse function; a scalar value
    # must not be stored as a plain int.
    with pytest.raises(ValueError, match="no built-in scalar parse"):
        parse_section(section, line + "\n")


def test_struct_entries_have_no_scalar_emit():
    with pytest.raises(ValueError, match="no built-in scalar emit"):
        serialize_section("ImmutableCFOptions", {"comparator": 5})

import unittest as _ut
import importlib.util as _ilu
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
_spec = _ilu.spec_from_file_location("cfoptions_maps_115", _Path(__file__).resolve().parents[1] / "tools" / "cfoptions_maps_115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class DoubleExactTests(_ut.TestCase):
    def test_type10_requires_finite_decimal_double(self):
        entry = {"type": 10}
        for raw in ("nan", "inf", "-inf", "1e999", "1_0", " 1.5", "1.5 ", "", 1.5, None):
            with self.assertRaisesRegex(ValueError, "bad type 10 value"):
                TOOL_MOD._coerce(entry, raw)
        self.assertEqual(TOOL_MOD._coerce(entry, "1.5"), 1.5)
        self.assertEqual(TOOL_MOD._coerce(entry, "-2e3"), -2000.0)
        self.assertEqual(TOOL_MOD._coerce(entry, ".25"), 0.25)



class PinnedConstants2145Tests(_ut.TestCase):
    def test_tampered_pinned_tables_refused_2145(self):
        # ENTRIES={} spelled window_bits an unknown option;
        # MAPS={} dropped the five map globals;
        # NAMED_ENUMS={} spelled a named enum unparseable;
        # VERIFICATION_IGNORED=0 spelled normal entries
        # accepted-and-ignored.
        saved = (TOOL_MOD.ENTRIES, TOOL_MOD.MAPS,
                 TOOL_MOD.NAMED_ENUMS,
                 TOOL_MOD.VERIFICATION_IGNORED)
        fields = ('ENTRIES', 'MAPS', 'NAMED_ENUMS',
                  'VERIFICATION_IGNORED')
        try:
            for field, bad, call in (
                    ('ENTRIES', {}, lambda: TOOL_MOD.lookup(
                        'CompressionOptions', 'window_bits')),
                    ('MAPS', {}, lambda: TOOL_MOD.map_entries(
                        'CompressionOptions')),
                    ('NAMED_ENUMS', {}, lambda: TOOL_MOD.lookup(
                        'CompressionOptions', 'window_bits')),
                    ('VERIFICATION_IGNORED', 0,
                     lambda: TOOL_MOD.ignored_entries(
                         'CompressionOptions'))):
                setattr(TOOL_MOD, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        call()
                finally:
                    setattr(TOOL_MOD, field,
                            saved[fields.index(field)])
        finally:
            (TOOL_MOD.ENTRIES, TOOL_MOD.MAPS,
             TOOL_MOD.NAMED_ENUMS,
             TOOL_MOD.VERIFICATION_IGNORED) = saved
        self.assertEqual(
            TOOL_MOD.lookup('CompressionOptions',
                            'window_bits')['offset'], 0)
        self.assertEqual(
            len(TOOL_MOD.map_entries('CompressionOptions')), 9)



class PinnedEntryValues0345Tests(_ut.TestCase):
    def test_tampered_entry_and_enum_values_refused_0345(self):
        # The key pin did not see values rewritten in
        # place: window_bits offset 0->8 spelled another
        # struct field, ttl verification 4->0 spelled an
        # accepted-and-ignored entry stored, and
        # kZSTD 7->8 stored another compression enum.
        entry = TOOL_MOD.ENTRIES[
            ('CompressionOptions', 'window_bits')]
        ttl = TOOL_MOD.ENTRIES[
            ('CompactionOptionsFIFO', 'ttl')]
        try:
            entry['offset'] = 8
            with self.assertRaisesRegex(
                    ValueError, 'not the pinned value'):
                TOOL_MOD.lookup(
                    'CompressionOptions', 'window_bits')
            entry['offset'] = 0
            ttl['verification'] = 0
            with self.assertRaisesRegex(
                    ValueError, 'not the pinned value'):
                TOOL_MOD.parse_section(
                    'CompactionOptionsFIFO', 'ttl=5')
            ttl['verification'] = 4
            TOOL_MOD.NAMED_ENUMS[13]['kZSTD'] = 8
            with self.assertRaisesRegex(
                    ValueError, 'not the pinned value'):
                TOOL_MOD.parse_section(
                    'MutableCFOptions', 'compression=kZSTD')
        finally:
            entry['offset'] = 0
            ttl['verification'] = 4
            TOOL_MOD.NAMED_ENUMS[13]['kZSTD'] = 7
        self.assertEqual(
            TOOL_MOD.lookup('CompressionOptions',
                            'window_bits')['offset'], 0)
        self.assertEqual(
            TOOL_MOD.parse_section(
                'MutableCFOptions', 'compression=kZSTD'),
            ({'compression': 7}, []))
        self.assertEqual(
            TOOL_MOD.parse_section(
                'CompactionOptionsFIFO', 'ttl=5'),
            ({}, ['ttl']))
