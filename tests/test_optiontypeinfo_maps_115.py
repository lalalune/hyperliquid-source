"""Tests for tools/optiontypeinfo_maps_115.py.

The expectations are target-grounded: every entry comes from the static
initializer 0x60aa2b0 (research/work-items/RE-001-optiontypeinfo-maps-115/
records.json, reproduced by census.py and special_pairs.py), every enum
name from the four enum-name maps built by that initializer, and the
apply/serialize rules from the per-entry apply function 0x60bedc0 and
the serialize dispatch 0x60ba600.  The tests exercise the behavior end
to end -- name -> map -> offset/type/verification -> field write or
ignore -> serialized value -- not only constants.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import optiontypeinfo_maps_115 as m


def _fresh():
    return {"mutable": {}, "dboptions": {}}


def test_two_maps_100_entries():
    # #4233 claimed one 92-entry DBOptions map; the initializer builds
    # two maps (19 + 81) plus four enum-name maps.
    assert len(m.MUTABLE_ENTRIES) == 19
    assert len(m.DBOPTIONS_ENTRIES) == 81
    assert len(m.MUTABLE_ENTRIES) + len(m.DBOPTIONS_ENTRIES) == 100


def test_names_are_unique_within_each_map():
    for table in (m.MUTABLE_ENTRIES, m.DBOPTIONS_ENTRIES):
        names = [e[0] for e in table]
        assert len(names) == len(set(names))


def test_maps_are_disjoint():
    mutable = {e[0] for e in m.MUTABLE_ENTRIES}
    dboptions = {e[0] for e in m.DBOPTIONS_ENTRIES}
    assert not mutable & dboptions


def test_mutable_map_is_the_first_19_blocks():
    # Blocks 0-18, MutableDBOptions fields, all flags 0x100.
    assert m.MUTABLE_ENTRIES[0][0] == "allow_os_buffer"
    assert m.MUTABLE_ENTRIES[18][0] == "max_background_flushes"
    assert all(e[4] == 0x100 for e in m.MUTABLE_ENTRIES)
    assert m.lookup("max_background_compactions") == (
        "mutable", ("max_background_compactions", 4, 1, 0, 0x100, None))


def test_dboptions_map_has_the_eight_specials():
    specials = {"wal_filter", "wal_recovery_mode",
                "access_hint_on_compaction_start", "info_log_level",
                "env", "file_checksum_gen_factory", "statistics",
                "lowest_used_cache_tier"}
    names = {e[0] for e in m.DBOPTIONS_ENTRIES}
    assert specials <= names
    assert m.lookup("wal_filter")[1] == (
        "wal_filter", 0x188, 22, 1, 0x1201, None)
    assert m.lookup("env")[1] == ("env", 0x8, 26, 0, 0x2001, None)
    assert m.lookup("statistics")[1] == (
        "statistics", 0x48, 22, 0, 0x3401, None)
    assert m.lookup("file_checksum_gen_factory")[1] == (
        "file_checksum_gen_factory", 0x1A8, 22, 3, 0x1400, None)


def test_enum_entries_carry_their_maps():
    assert m.lookup("wal_recovery_mode")[1][5] == "0x6506ec0"
    assert m.lookup("access_hint_on_compaction_start")[1][5] == "0x6506e80"
    assert m.lookup("info_log_level")[1][5] == "0x6506e00"
    assert m.lookup("lowest_used_cache_tier")[1][5] == "0x6506e40"
    for name in ("wal_recovery_mode", "access_hint_on_compaction_start",
                 "info_log_level", "lowest_used_cache_tier"):
        assert m.lookup(name)[1][2] == 18  # mid-helper enum type
        assert m.lookup(name)[1][3] == 0   # verification 0
        assert m.lookup(name)[1][4] == 0   # flags 0


def test_enum_maps_have_the_right_contents():
    assert m.ENUM_MAPS["0x6506ec0"] == {
        "kTolerateCorruptedTailRecords": 0, "kAbsoluteConsistency": 1,
        "kPointInTimeRecovery": 2, "kSkipAnyCorruptedRecords": 3}
    assert m.ENUM_MAPS["0x6506e80"] == {
        "NONE": 0, "NORMAL": 1, "SEQUENTIAL": 2, "WILLNEED": 3}
    assert m.ENUM_MAPS["0x6506e40"] == {
        "kVolatileTier": 0, "kNonVolatileBlockTier": 1}
    assert m.ENUM_MAPS["0x6506e00"] == {
        "DEBUG_LEVEL": 0, "INFO_LEVEL": 1, "WARN_LEVEL": 2,
        "ERROR_LEVEL": 3, "FATAL_LEVEL": 4, "HEADER_LEVEL": 5}


def test_offset_zero_splits_two_real_thirteen_ignored():
    real, ignored = m.offset_zero_entries()
    assert {e[0] for _, e in real} == {
        "max_background_jobs", "create_if_missing"}
    assert all(e[3] == 0 for _, e in real)
    assert len(ignored) == 13
    assert all(e[3] == 4 for _, e in ignored)
    assert {e[0] for _, e in ignored} == {
        "allow_os_buffer", "base_background_compactions",
        "use_direct_writes", "disableDataSync", "disable_data_sync",
        "experimental_allow_mempurge", "experimental_mempurge_policy",
        "experimental_mempurge_threshold", "skip_log_error_on_recovery",
        "new_table_reader_for_compaction_inputs", "preserve_deletes",
        "concurrent_prepare", "seq_per_batch"}


def test_real_offset_zero_fields_are_written():
    opts = _fresh()
    status, applied, _ = m.apply(opts, "max_background_jobs", "8")
    assert status == "OK" and applied
    assert opts["mutable"][0] == 8
    status, applied, _ = m.apply(opts, "create_if_missing", "true")
    assert status == "OK" and applied
    assert opts["dboptions"][0] is True
    # The two offset-0 fields live in different structs.
    assert opts["mutable"][0] != opts["dboptions"][0]


def test_verification_4_entries_are_accepted_and_ignored():
    opts = _fresh()
    for name in ("allow_os_buffer", "base_background_compactions",
                 "use_direct_writes", "disableDataSync",
                 "disable_data_sync", "experimental_allow_mempurge",
                 "experimental_mempurge_policy",
                 "experimental_mempurge_threshold",
                 "skip_log_error_on_recovery",
                 "new_table_reader_for_compaction_inputs",
                 "preserve_deletes", "concurrent_prepare",
                 "seq_per_batch", "rate_limiter"):
        status, applied, note = m.apply(opts, name, "true")
        assert status == "OK" and not applied, name
        assert "ignored" in note, name
    assert opts == {"mutable": {}, "dboptions": {}}


def test_enum_apply_and_serialize_round_trip():
    opts = _fresh()
    cases = [
        ("wal_recovery_mode", "kPointInTimeRecovery", 0x172, 2),
        ("access_hint_on_compaction_start", "WILLNEED", 0x128, 3),
        ("info_log_level", "FATAL_LEVEL", 0x40, 4),
        ("lowest_used_cache_tier", "kNonVolatileBlockTier", 0x1F8, 1),
    ]
    for name, text, offset, value in cases:
        status, applied, _ = m.apply(opts, name, text)
        assert status == "OK" and applied, name
        assert opts["dboptions"][offset] == value, name
        assert m.serialize(opts, name) == text, name
    # Integer spellings work too, and unknown names error.
    status, applied, _ = m.apply(opts, "wal_recovery_mode", "1")
    assert status == "OK" and opts["dboptions"][0x172] == 1
    status, applied, _ = m.apply(opts, "wal_recovery_mode", "kNope")
    assert status.startswith("Error parsing") and not applied


def test_scalar_apply_and_serialize():
    opts = _fresh()
    assert m.apply(opts, "max_open_files", "65535")[1]
    assert opts["mutable"][0x40] == 65535
    assert m.serialize(opts, "max_open_files") == "65535"
    assert m.apply(opts, "bytes_per_sync", "1048576")[1]
    assert opts["mutable"][0x48] == 1048576
    assert m.apply(opts, "db_log_dir", "/tmp/logs")[1]
    assert opts["dboptions"][0x78] == "/tmp/logs"
    assert m.serialize(opts, "db_log_dir") == "/tmp/logs"
    assert m.apply(opts, "use_fsync", "false")[1]
    assert opts["dboptions"][0x58] is False
    assert m.serialize(opts, "use_fsync") == "false"
    # Bad values error instead of writing.
    status, applied, _ = m.apply(opts, "max_open_files", "notanint")
    assert status.startswith("Error parsing") and not applied


def test_nested_and_shared_ptr_entries_need_their_custom_parse():
    opts = _fresh()
    for name in ("wal_filter", "statistics", "file_checksum_gen_factory",
                 "env", "rate_limiter_bytes_per_sec", "listeners"):
        status, applied, note = m.apply(opts, name, "x")
        assert status == "OK" and not applied, name
        assert "custom parse" in note, name
    assert opts == {"mutable": {}, "dboptions": {}}


def test_unknown_name_errors_like_the_binary():
    opts = _fresh()
    status, applied, _ = m.apply(opts, "not_an_option", "1")
    assert status == "Unrecognized option: not_an_option"
    assert not applied


def test_wal_compression_takes_registry_names_only():
    # Type 13 is the name lookup 0x60be400 in registry 0x6507120
    # (names: RE-001-enum-registries-115/registries.tsv).
    for text, value in (
            ("kNoCompression", 0), ("kSnappyCompression", 1),
            ("kZlibCompression", 2), ("kBZip2Compression", 3),
            ("kLZ4Compression", 4), ("kLZ4HCCompression", 5),
            ("kXpressCompression", 6), ("kZSTD", 7),
            ("kZSTDNotFinalCompression", 64),
            ("kDisableCompressionOption", 255)):
        opts = _fresh()
        assert m.apply(opts, "wal_compression", text)[:2] == ("OK", True)
        assert opts["dboptions"] == {0x196: value}
        assert m.serialize(opts, "wal_compression") == text


def test_wal_compression_miss_stores_nothing():
    # 0x60be400 never converts digits: a miss returns 0 and the
    # field keeps its previous byte.
    for text in ("2", "0", "0x7", "255", "", "kzstd", " kZSTD", "kZSTD ",
                 "kZST", "kNope"):
        opts = _fresh()
        opts["dboptions"][0x196] = 7
        status, applied, _ = m.apply(opts, "wal_compression", text)
        assert status == f"Error parsing: wal_compression={text}"
        assert not applied
        assert opts == {"mutable": {}, "dboptions": {0x196: 7}}


def test_wal_compression_serializes_the_stored_byte():
    # 0x60bb1c7 is movzbl: bits above the byte are never compared,
    # and a byte outside the registry has no serialized value.
    opts = _fresh()
    for value, text in ((0x101, "kSnappyCompression"),
                        (-1, "kDisableCompressionOption"),
                        (256, "kNoCompression"), (8, None), (254, None)):
        opts["dboptions"][0x196] = value
        assert m.serialize(opts, "wal_compression") == text
    for bad in (True, 2.0, "kZSTD"):
        opts["dboptions"][0x196] = bad
        with pytest.raises(ValueError):
            m.serialize(opts, "wal_compression")


def test_type_widths_match_the_field_offsets():
    # stats_dump_period_sec / stats_persist_period_sec are 4-byte fields
    # (+0x30, +0x34) and parse as type 4; the uint64 fields are type 7.
    assert m.lookup("stats_dump_period_sec")[1][2] == 4
    assert m.lookup("stats_persist_period_sec")[1][2] == 4
    assert m.lookup("delayed_write_rate")[1][2] == 7
    assert m.lookup("writable_file_max_buffer_size")[1][2] == 8
    assert m.lookup("max_subcompactions")[1][2] == 6


def test_serialize_native_width():
    opts = {"mutable": {0x0: 2 ** 32 + 5, 0x8: -1, 0x18: 2 ** 64 + 7,
                        0xc: 256},
            "dboptions": {}}
    assert m.serialize(opts, "max_background_jobs") == "5"
    assert m.serialize(opts, "max_subcompactions") == "4294967295"
    assert m.serialize(opts, "delayed_write_rate") == "7"
    assert m.serialize(opts, "avoid_flush_during_shutdown") == "false"
    opts = _fresh()
    opts["mutable"][0x0] = "unread"
    assert m.serialize(opts, "allow_os_buffer") is None
    assert m.serialize(_fresh(), "max_background_jobs") is None


def test_decimal_prefix_and_suffix_routes():
    opts = _fresh()
    for name, text, expected in (
        ("max_background_jobs", "2097152K", "-2147483648"),
        ("max_background_jobs", "2T", "2"),
        ("stats_dump_period_sec", "003Mrest", "3145728"),
        ("max_subcompactions", "0x10", "0"),
        ("delayed_write_rate", "-1", "18446744073709551615"),
        ("writable_file_max_buffer_size", "1t", "1099511627776"),
        ("use_fsync", "0", "false"),
    ):
        assert m.apply(opts, name, text)[1]
        assert m.serialize(opts, name) == expected
    # Kind 2 goes through stoll and checks i32 *after* shifting.
    assert m._parse_scalar(2, "-1") == -1
    assert m._parse_scalar(2, "16777216T") == 0
    assert m._parse_scalar(3, "8388608T") == -(1 << 63)


def test_invalid_scalar_preserves_previous_field():
    for name, value in (
        ("max_background_jobs", "2147483648"),
        ("stats_dump_period_sec", "4G"),
        ("max_subcompactions", "-1"),
        ("delayed_write_rate", "18446744073709551616"),
        ("use_fsync", "True"),
        ("use_fsync", "true\0x"),
    ):
        opts = _fresh()
        assert m.apply(opts, name, "1")[1]
        before = {key: fields.copy() for key, fields in opts.items()}
        status, applied, _ = m.apply(opts, name, value)
        assert status.startswith("Error parsing") and not applied
        assert opts == before


def test_signed_and_unsigned_dispatch():
    # Type 2 and 3 are additional jump-table cases, even though
    # neither is represented by a row in these two DB maps.
    for code, width in ((1, 32), (2, 32), (3, 64)):
        sign = 1 << (width - 1)
        assert m.emit_integer(code, sign) == str(-sign)
        assert m.emit_integer(code, 2 * sign - 1) == "-1"
        assert m._parse_scalar(code, str(-sign)) == -sign
        with pytest.raises(ValueError):
            m._parse_scalar(code, str(sign))
        with pytest.raises(ValueError):
            m._parse_scalar(code, str(-sign - 1))
    for code, width in ((4, 32), (6, 32), (7, 64), (8, 64)):
        assert m.emit_integer(code, -1) == str((1 << width) - 1)


def test_serialize_refuses_non_integer_storage():
    opts = _fresh()
    for bad in (True, 1.5, "123"):
        opts["mutable"][0] = bad
        with pytest.raises(ValueError):
            m.serialize(opts, "max_background_jobs")
    opts["mutable"][0xc] = 257
    assert m.serialize(opts, "avoid_flush_during_shutdown") == "true"

def test_option_maps_exact_stored_keys():
    class Resp(str):
        pass

    # Exact map/offset keys apply and serialize as before.
    opts = _fresh()
    assert m.apply(opts, "max_background_jobs", "5")[:2] == ("OK", True)
    assert opts == {"mutable": {0: 5}, "dboptions": {}}
    assert m.serialize(opts, "max_background_jobs") == "5"
    # A str-subclass map key is not the documented map: the
    # write/read arms keep the missing-map KeyError, while a
    # verification-4 entry never reads the options at all.
    respelled = {Resp("mutable"): {}, "dboptions": {}}
    with pytest.raises(KeyError):
        m.apply(respelled, "max_background_jobs", "5")
    with pytest.raises(KeyError):
        m.serialize(respelled, "max_background_jobs")
    assert m.apply(respelled, "allow_os_buffer", "true")[:2] == \
        ("OK", False)
    assert m.serialize(respelled, "allow_os_buffer") is None
    # A float offset key reads as missing in serialize and
    # refuses a store that would leave it as the spelling.
    opts = {"mutable": {0.0: 5}, "dboptions": {}}
    assert m.serialize(opts, "max_background_jobs") is None
    with pytest.raises(ValueError):
        m.apply(opts, "max_background_jobs", "5")
    assert opts == {"mutable": {0.0: 5}, "dboptions": {}}
    # Respelled option/map names and kinds do not alias.
    assert m.lookup(Resp("max_background_jobs")) is None
    with pytest.raises(ValueError):
        m.entries(Resp("mutable"))
    with pytest.raises(ValueError):
        m.parse_integer(1.0, "5")
    with pytest.raises(ValueError):
        m.emit_integer(True, 1)


@pytest.mark.parametrize("name, offset, value, text", [
    ("db_log_dir", 0x78, r"C:\logs", r"C\:\\logs"),
    ("db_log_dir", 0x78, "/var/log/db#1", r"/var/log/db\#1"),
    ("wal_dir", 0x98, "/var/log\nnext", r"/var/log\nnext"),
    ("wal_dir", 0x98, "/var/log\rnext", r"/var/log\rnext"),
    ("wal_dir", 0x98, "/plain/path", "/plain/path"),
    ("wal_dir", 0x98, b"/a:b", r"/a\:b"),
])
def test_string_values_are_escaped(name, offset, value, text):
    # Kind 9 of 0x60ba600 is escape_copy 0x61d0f30.
    options = {"mutable": {}, "dboptions": {offset: value}}
    assert m.serialize(options, name) == text
