#!/usr/bin/env python3
"""Tests for tools/options_dump_115.py (RE-001-options-dump-115).

Every expectation is grounded in the packet's records.json / the
binary: the 0x5d8b3c0 jump table, the #4239 registry maps, the
bool/enum value rules and the dump's branch structure.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools import options_dump_115 as model  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-001-options-dump-115"


class TestEnumNames(unittest.TestCase):
    def test_named_values(self):
        self.assertEqual(model.compression_type_name(0), "NoCompression")
        self.assertEqual(model.compression_type_name(1), "Snappy")
        self.assertEqual(model.compression_type_name(2), "Zlib")
        self.assertEqual(model.compression_type_name(3), "BZip2")
        self.assertEqual(model.compression_type_name(4), "LZ4")
        self.assertEqual(model.compression_type_name(5), "LZ4HC")
        self.assertEqual(model.compression_type_name(6), "Xpress")
        self.assertEqual(model.compression_type_name(7), "ZSTD")
        self.assertEqual(model.compression_type_name(64), "ZSTDNotFinal")
        self.assertEqual(model.compression_type_name(255), "DisableOption")

    def test_default_arm_is_empty(self):
        for value in (8, 9, 63, 65, 128, 254):
            self.assertEqual(model.compression_type_name(value), "")

    def test_as_built_values_match_4239(self):
        # #4239 pinned kZSTDNotFinalCompression=64 and
        # kDisableCompressionOption=255; the jump table agrees.
        self.assertEqual(model.COMPRESSION_NAMES[64], "ZSTDNotFinal")
        self.assertEqual(model.COMPRESSION_NAMES[255], "DisableOption")


class TestRegistries(unittest.TestCase):
    def test_style_map(self):
        self.assertEqual(len(model.COMPACTION_STYLE_NAMES), 4)
        self.assertEqual(model.COMPACTION_STYLE_NAMES[1],
                         "kCompactionStyleUniversal")
        self.assertEqual(model.registry_name(
            model.COMPACTION_STYLE_NAMES, 3), "kCompactionStyleNone")
        self.assertEqual(model.registry_name(
            model.COMPACTION_STYLE_NAMES, 9), "unknown_9")

    def test_pri_map(self):
        self.assertEqual(len(model.COMPACTION_PRI_NAMES), 5)
        self.assertEqual(model.COMPACTION_PRI_NAMES[4], "kRoundRobin")
        self.assertEqual(model.registry_name(
            model.COMPACTION_PRI_NAMES, 7), "unknown_7")

    def test_stop_style_map(self):
        self.assertEqual(len(model.COMPACTION_STOP_STYLE_NAMES), 2)
        self.assertEqual(model.COMPACTION_STOP_STYLE_NAMES[1],
                         "kCompactionStopStyleTotalSize")

    def test_registry_addresses(self):
        self.assertEqual(model.STYLE_REGISTRY, 0x6507260)
        self.assertEqual(model.PRI_REGISTRY, 0x6507220)
        self.assertEqual(model.STOP_STYLE_REGISTRY, 0x65071E0)


class TestByteWidthReads(unittest.TestCase):
    # The value rules read the compression, registry and bool
    # fields as single bytes: bits above bit 7 are not in the
    # object, so a stored byte of 0xff is Disabled however the
    # caller spells the integer, and bool/non-integer operands
    # are refused instead of aliasing a byte value.

    def test_registry_reads_byte_width(self):
        self.assertEqual(model.registry_name(
            model.COMPACTION_STYLE_NAMES, 257),
            "kCompactionStyleUniversal")
        self.assertEqual(model.registry_name(
            model.COMPACTION_STYLE_NAMES, 300), "unknown_44")
        # 0x60b6b20 / 0x60b6870 use movsbl: high-bit bytes format as signed int8.
        self.assertEqual(model.registry_name(
            model.COMPACTION_STYLE_NAMES, -1), "unknown_-1")
        self.assertEqual(model.registry_name(
            model.COMPACTION_STYLE_NAMES, 0xFF), "unknown_-1")
        self.assertEqual(model.registry_name(
            model.COMPACTION_PRI_NAMES, 0x80), "unknown_-128")

    def test_bool_reads_byte_width(self):
        self.assertEqual(model.bool_str(256), "false")
        self.assertEqual(model.bool_str(512), "false")
        self.assertEqual(model.bool_str(-256), "false")
        self.assertEqual(model.bool_str(257), "true")

    def test_bottommost_ff_compare_reads_byte_width(self):
        for value in (511, 767):
            lines = model.dump_lines(
                {"bottommost_compression": value})
            self.assertIn(
                "Options.bottommost_compression: Disabled", lines)

    def test_dump_byte_lines_read_byte_width(self):
        lines = model.dump_lines({"compaction_style": 257})
        self.assertIn(
            "Options.compaction_style: kCompactionStyleUniversal",
            lines)
        lines = model.dump_lines({"enable_blob_files": 256})
        self.assertIn("Options.enable_blob_files: false", lines)

    def test_byte_reads_refuse_non_exact_integers(self):
        with self.assertRaises(ValueError):
            model.compression_type_name(True)
        with self.assertRaises(ValueError):
            model.compression_type_name(1.0)
        with self.assertRaises(ValueError):
            model.bool_str(1.5)
        with self.assertRaises(ValueError):
            model.registry_name(model.COMPACTION_STYLE_NAMES, 1.0)
        with self.assertRaises(ValueError):
            model.dump_lines({"compaction_style": 0.0})
        with self.assertRaises(ValueError):
            model.dump_lines({"enable_blob_files": False})

    def test_byte_domain_unchanged(self):
        for value in range(256):
            self.assertEqual(
                model.compression_type_name(value),
                model.COMPRESSION_NAMES.get(value, ""))
            self.assertEqual(
                model.bool_str(value),
                "true" if value else "false")
            signed_v = value - 0x100 if value >= 0x80 else value
            self.assertEqual(
                model.registry_name(
                    model.COMPACTION_STYLE_NAMES, value),
                model.COMPACTION_STYLE_NAMES.get(
                    signed_v, "unknown_%d" % signed_v))


class TestHelperGate(unittest.TestCase):
    def test_header_always_emits(self):
        for logger_level in range(6):
            self.assertTrue(model.should_log(logger_level, 5))

    def test_info_gate(self):
        self.assertTrue(model.should_log(1, 1))
        self.assertTrue(model.should_log(0, 1))
        self.assertFalse(model.should_log(2, 1))
        self.assertFalse(model.should_log(5, 1))


    def test_should_log_compares_unsigned_low_bytes(self):
        # 0x5fcee42..0x5fcee48: call *0x40(%rax); cmp %bpl,%al; ja 5fcee63
        self.assertFalse(model.should_log(-1, 5))   # 0xff > 0x05 -> ja skips
        self.assertFalse(model.should_log(6, 5))    # 0x06 > 0x05 -> ja skips even HEADER
        self.assertTrue(model.should_log(5, -1))    # 0x05 <= 0xff -> emits
        self.assertTrue(model.should_log(256, 5))   # 0x00 <= 0x05 -> emits
        self.assertFalse(model.should_log(258, 1))  # 0x02 > 0x01 -> skips

    def test_malformed_levels_refused(self):
        for bad in (True, 1.0, "1", None):
            with self.assertRaises(ValueError):
                model.should_log(bad, 5)
            with self.assertRaises(ValueError):
                model.should_log(1, bad)

    def test_level_constants(self):
        self.assertEqual((model.DEBUG_LEVEL, model.INFO_LEVEL,
                          model.WARN_LEVEL, model.ERROR_LEVEL,
                          model.FATAL_LEVEL, model.HEADER_LEVEL),
                         (0, 1, 2, 3, 4, 5))


class TestDumpLines(unittest.TestCase):
    def test_bool_strings(self):
        self.assertEqual(model.bool_str(0), "false")
        self.assertEqual(model.bool_str(1), "true")
        self.assertEqual(model.bool_str(0xFF), "true")

    def test_empty_compression_list_logs_scalar(self):
        lines = model.dump_lines({"compression": 7})
        self.assertIn("Options.compression: ZSTD", lines)
        self.assertFalse(any("compression[" in line for line in lines))

    def test_nonempty_compression_list_logs_per_level(self):
        lines = model.dump_lines({"compression_per_level": [0, 7, 64]})
        self.assertIn("Options.compression[0]: NoCompression", lines)
        self.assertIn("Options.compression[1]: ZSTD", lines)
        self.assertIn("Options.compression[2]: ZSTDNotFinal", lines)
        self.assertFalse(any(line.strip().startswith(
            "Options.compression:") for line in lines))

    def test_bottommost_ff_is_disabled(self):
        lines = model.dump_lines({"bottommost_compression": 0xFF})
        self.assertIn("Options.bottommost_compression: Disabled",
                      lines)

    def test_bottommost_other_uses_enum_name(self):
        lines = model.dump_lines({"bottommost_compression": 1})
        self.assertIn("Options.bottommost_compression: Snappy",
                      lines)

    def test_null_names(self):
        lines = model.dump_lines({})
        self.assertIn("Options.merge_operator: None", lines)
        self.assertIn("Options.prefix_extractor: nullptr", lines)

    def test_canonical_factories(self):
        lines = model.dump_lines({"table_factory": "default",
                                  "sst_partitioner_factory": "default"})
        self.assertIn("Options.table_factory: BlockBasedTable",
                      lines)
        self.assertIn("Options.sst_partitioner_factory: "
                      "SstPartitionerFixedPrefixFactory", lines)

    def test_blob_cache_null_skips_three_lines(self):
        with_cache = model.dump_lines({"blob_cache": "SharedCache"})
        without_cache = model.dump_lines({"blob_cache": None})
        self.assertEqual(len(with_cache) - len(without_cache), 3)
        self.assertFalse(any("blob_cache" in line
                             for line in without_cache))

    def test_prepopulated_values(self):
        flush = model.dump_lines({"blob_cache": "C",
                                  "blob_cache_prepopulated": 1})
        disabled = model.dump_lines({"blob_cache": "C",
                                     "blob_cache_prepopulated": 0})
        self.assertIn("blob_cache prepopulated: flush only", flush)
        self.assertIn("blob_cache prepopulated: disabled", disabled)

    def test_malformed_scalars_refused(self):
        # bool/float/str must not coerce into integer struct fields.
        for bad in (True, 2.9, "7"):
            with self.assertRaises(ValueError):
                model.dump_lines({"num_levels": bad})
            with self.assertRaises(ValueError):
                model.dump_lines(
                    {"max_bytes_for_level_multiplier_additional": [bad]})
            with self.assertRaises(ValueError):
                model.dump_lines({"blob_cache": "C",
                                  "blob_cache_prepopulated": bad})
        for bad in (True, "1.5"):
            with self.assertRaises(ValueError):
                model.dump_lines({"max_bytes_for_level_multiplier": bad})
        # Controls: exact values and missing/None defaults still work.
        lines = model.dump_lines({"num_levels": 7,
                                  "max_bytes_for_level_multiplier": 1.5})
        self.assertIn("Options.num_levels: 7", lines)
        self.assertIn("Options.max_bytes_for_level_multiplier: 1.500000",
                      lines)
        self.assertIn("Options.num_levels: 0",
                      model.dump_lines({"num_levels": None}))

    def test_line_counts(self):
        # 91 main-body lines; each loop adds (n - 1) over its single
        # call site in the count, and the blob-cache null skip
        # removes 3.
        base = model.dump_lines({"compression_per_level": [7]})
        self.assertEqual(len(base), 87)  # 91 - 3 blob - 1 empty loop
        three = model.dump_lines({"compression_per_level": [7, 0, 1]})
        self.assertEqual(len(three), 89)
        empty = model.dump_lines({})
        self.assertEqual(len(empty), 87)
        with_cache = model.dump_lines(
            {"blob_cache": "C", "compression_per_level": [7]})
        self.assertEqual(len(with_cache), 90)
        full = model.dump_lines(
            {"blob_cache": "C", "compression_per_level": [7, 0, 1],
             "max_bytes_for_level_multiplier_additional": [1, 2]})
        self.assertEqual(len(full), 94)


    def test_stop_style_is_signed_i32_and_scalar_c_widths(self):
        # 0x60b5aea (`mov 0x100(%rbx),%edi`) + 0x60b6500 cold block:
        # stop_style is a 32-bit signed int, not a byte.
        self.assertEqual(
            model.registry_name(model.COMPACTION_STOP_STYLE_NAMES, 0x100),
            "unknown_256")
        self.assertEqual(
            model.registry_name(model.COMPACTION_STOP_STYLE_NAMES, -1),
            "unknown_-1")
        lines = model.dump_lines({
            "compaction_options_universal.stop_style": 0x100,
            "compaction_style": 0xFF,
            "disable_auto_compactions": -1,
            "max_write_buffer_number": 0x1_0000_0007,
            "compression_opts.max_dict_bytes": -1,
            "write_buffer_size": -1,
            "max_bytes_for_level_multiplier_additional": [0xFFFFFFFF],
            "blob_cache": "C",
            "blob_cache_prepopulated": 0x101,
        })
        self.assertIn(
            "Options.compaction_options_universal.stop_style: unknown_256",
            lines)
        self.assertIn("Options.compaction_style: unknown_-1", lines)
        # movzbl 0x2b0(%rbx),%ecx -> 255
        self.assertIn("Options.disable_auto_compactions: 255", lines)
        # signed 32-bit %d
        self.assertIn("Options.max_write_buffer_number: 7", lines)
        self.assertIn(
            "Options.max_bytes_for_level_multiplier_addtl[0]: -1", lines)
        # unsigned 32-bit %u and unsigned 64-bit %zu
        self.assertIn(
            "Options.compression_opts.max_dict_bytes: 4294967295", lines)
        self.assertIn(
            "Options.write_buffer_size: 18446744073709551615", lines)
        # cmpb $0x1, 0x1e0(%rbx) -> low byte 1 => flush only
        self.assertIn("blob_cache prepopulated: flush only", lines)


class TestStringArgumentsStopAtNul(unittest.TestCase):
    # "%s" gets a bare char pointer: 0x60b5269 loads the table_factory
    # options std::string data pointer into %rcx, 0x60b7086 the
    # blob_cache one, and the name lines pass slot 0x70 / 0x10 results.
    def test_percent_s_stops_at_first_nul(self):
        lines = model.dump_lines({
            "table_factory_options": "  a: 1\n\x00  b: 2\n",
            "blob_cache": "Cache\x00x",
            "blob_cache_options": "cap: 8\x00junk",
            "comparator": "cmp\x00tail",
        })
        self.assertIn("table_factory options:   a: 1\n", lines)
        self.assertIn("Options.blob_cache: Cache", lines)
        self.assertIn("blob_cache options: cap: 8", lines)
        self.assertIn("Options.comparator: cmp", lines)
        self.assertFalse(any("\x00" in line for line in lines))

    def test_nul_free_strings_unchanged(self):
        lines = model.dump_lines({"table_factory_options": "  a: 1\n"})
        self.assertIn("table_factory options:   a: 1\n", lines)
        self.assertIn("table_factory options: ", model.dump_lines({}))


class TestTablePropertiesCollectors(unittest.TestCase):
    PREFIX = "Options.table_properties_collectors: "

    def line(self, opts):
        lines = [text for text in model.dump_lines(opts)
                 if text.startswith(self.PREFIX)]
        self.assertEqual(len(lines), 1)
        return lines[0][len(self.PREFIX):]

    def test_every_name_is_followed_by_a_semicolon(self):
        # The loop 0x60b5d70..0x60b5e63 writes the name, then one 0x3b
        # byte, for every element; the copy at 0x60b5ec2 trims nothing.
        for names, expected in (
                (["A"], "A;"),
                (["A", "B"], "A;B;"),
                (["A", "B", "C"], "A;B;C;")):
            with self.subTest(names=names):
                self.assertEqual(
                    self.line({"table_properties_collectors": names}),
                    expected)

    def test_empty_vector_prints_no_separator(self):
        self.assertEqual(self.line({"table_properties_collectors": []}), "")
        self.assertEqual(self.line({}), "")


class TestFieldTableSync(unittest.TestCase):
    def test_model_fields_match_records(self):
        records = json.loads((PACKET / "records.json").read_text())
        packet_fields = [(f["line"], f["format"].strip(),
                          int(f["offset"], 16), f["kind"])
                         for f in records["fields"]]
        model_fields = [(line, fmt, off, kind)
                        for line, fmt, off, kind, _ in model.FIELDS]
        self.assertEqual(model_fields, packet_fields)
        self.assertEqual(len(model.FIELDS), 93)
        self.assertEqual(model.FIELD_COUNT, 93)

    def test_zero_pointer_qwords(self):
        for z in (0, 1 << 64):
            opts = {
                "comparator": "cmp",
                "memtable_factory": "SkipListFactory",
                "table_factory": "BlockBasedTable",
                "merge_operator": z,
                "compaction_filter": z,
                "compaction_filter_factory": z,
                "sst_partitioner_factory": z,
                "prefix_extractor": z,
                "memtable_insert_with_hint_prefix_extractor": z,
                "blob_cache": z,
            }
            lines = model.dump_lines(opts)
            self.assertIn("Options.merge_operator: None", lines)
            self.assertIn("Options.compaction_filter: None", lines)
            self.assertIn("Options.compaction_filter_factory: None", lines)
            self.assertIn("Options.sst_partitioner_factory: None", lines)
            self.assertIn("Options.prefix_extractor: nullptr", lines)
            self.assertIn(
                "Options.memtable_insert_with_hint_prefix_extractor: nullptr",
                lines)
            self.assertFalse(any(l.startswith("Options.blob_cache:") for l in lines))
            self.assertFalse(any(l.startswith("blob_cache options:") for l in lines))
            self.assertFalse(any(l.startswith("blob_cache prepopulated:") for l in lines))
        # bool False must not alias a null pointer qword
        self.assertFalse(model._is_null_qword(False))

    def test_function_ranges(self):
        self.assertEqual(model.DUMP_FUNCTION, (0x60B50C0, 0x60B79A6))
        self.assertEqual(model.HELPER_FUNCTION, (0x5FCEDA0, 0x5FCEE93))
        self.assertEqual(model.ENUMFN_FUNCTION, (0x5D8B3C0, 0x5D8B4CB))
        self.assertEqual(model.HOST_FUNCTION, (0x5D954B0, 0x5D96890))
        self.assertEqual(model.DUMP_HELPER_CALLS, 93)
        self.assertEqual(model.HELPER_DIRECT_CALLERS, 341)


if __name__ == "__main__":
    unittest.main()
