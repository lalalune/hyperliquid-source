"""End-to-end tests for the dump slot-method-names model (RE-001, node #115).

Each test drives an input through the model to an observable output:
helper routing by level, GetPrintableOptions dispatch by concrete
class, ToString guard outcomes, the host gate, Logger Close
idempotence, and the GetOption "id" special case.
"""

import json
from pathlib import Path
import unittest

from tools.dump_slot_method_names_115 import (
    BASE_GET_PRINTABLE_OPTIONS,
    BASE_TOSTRING,
    GET_OPTION,
    HEADER_LEVEL,
    INFO_LEVEL,
    autoroll_header_slot,
    blob_cache_options,
    cache_name,
    collector_to_string,
    collector_to_string_for_class,
    get_option_route,
    get_printable_options,
    helper_levelled,
    helper_nolevel,
    host_dump_gate,
    logger_close,
    logger_gate,
    vtable_slot,
)
from tools import dump_slot_method_names_115 as tool


class TestLoggerGate(unittest.TestCase):
    def test_gate_boundary(self):
        # Slot 5: skip iff level < log_level_; emit iff level >= log_level_.
        self.assertTrue(logger_gate(3, 3))
        self.assertTrue(logger_gate(5, 0))
        self.assertFalse(logger_gate(0, 1))
        self.assertFalse(logger_gate(2, 3))
        self.assertTrue(logger_gate(1, 1))

    def test_gate_reads_level_and_log_level_as_bytes(self):
        # Slot 5 compares sil against the log_level_ byte at +0x11:
        # bits above the low byte never reach the compare.
        self.assertFalse(logger_gate(0x100, 1))   # sil == 0 < 1
        self.assertTrue(logger_gate(5, 0x101))    # log_level_ byte 1
        self.assertFalse(logger_gate(0x105, 6))   # sil == 5 < 6
        self.assertTrue(logger_gate(0x105, 5))


class TestHelperLevelled(unittest.TestCase):
    def test_header_at_info_level_emits_via_log_header(self):
        path, emitted = helper_levelled(HEADER_LEVEL, INFO_LEVEL)
        self.assertEqual(path, "log_header")
        self.assertTrue(emitted)

    def test_header_at_warn_level_dropped_by_regate(self):
        # LogHeader forwards to Logv(INFO_LEVEL=1); 1 < 2 drops it.
        path, emitted = helper_levelled(HEADER_LEVEL, 2)
        self.assertEqual(path, "log_header")
        self.assertFalse(emitted)

    def test_header_at_debug_level_emits(self):
        self.assertEqual(helper_levelled(HEADER_LEVEL, 0), ("log_header", True))

    def test_plain_level_passes_gate(self):
        self.assertEqual(helper_levelled(3, 3), ("logv_levelled", True))
        self.assertEqual(helper_levelled(3, 2), ("logv_levelled", True))

    def test_plain_level_below_gate_skips(self):
        self.assertEqual(helper_levelled(3, 4), ("skip", False))
        self.assertEqual(helper_levelled(0, 1), ("skip", False))

    def test_level_zero_at_debug_emits(self):
        self.assertEqual(helper_levelled(0, 0), ("logv_levelled", True))

    def test_helper_reads_level_as_byte(self):
        # The helper's pre-gate (cmp %bpl,%al), header test
        # (cmp $0x5,%bpl) and forward (movzbl %bpl,%esi) all read
        # only the level's low byte; log_level_ is a byte too.
        self.assertEqual(helper_levelled(0x100, 1), ("skip", False))
        self.assertEqual(helper_levelled(0x105, 1), ("log_header", True))
        self.assertEqual(helper_levelled(0x105, 2), ("log_header", False))
        self.assertEqual(helper_levelled(5, 0x102), ("log_header", False))
        self.assertEqual(helper_levelled(0x103, 3), ("logv_levelled", True))


class TestHelperNolevel(unittest.TestCase):
    def test_nolevel_at_info_emits(self):
        self.assertEqual(helper_nolevel(1), ("log_header", True))

    def test_nolevel_at_warn_drops(self):
        self.assertEqual(helper_nolevel(2), ("log_header", False))

    def test_nolevel_at_debug_emits(self):
        self.assertEqual(helper_nolevel(0), ("log_header", True))

    def test_nolevel_reads_log_level_as_byte(self):
        # LogHeader re-gates through slot 5 against the +0x11 byte.
        self.assertEqual(helper_nolevel(0x101), ("log_header", True))
        self.assertEqual(helper_nolevel(0x102), ("log_header", False))


class TestLoggerClose(unittest.TestCase):
    def test_first_close_calls_close_impl(self):
        action, closed = logger_close(False)
        self.assertEqual(action, "close_impl")
        self.assertTrue(closed)

    def test_second_close_is_noop_ok(self):
        action, closed = logger_close(True)
        self.assertEqual(action, "ok_noop")
        self.assertTrue(closed)

    def test_close_reads_closed_flag_as_byte(self):
        # cmpb $0x0,0x10(%rsi): only the low byte of closed_ decides.
        self.assertEqual(logger_close(0x100), ("close_impl", True))
        self.assertEqual(logger_close(0x101), ("ok_noop", True))
        self.assertEqual(logger_close(2), ("ok_noop", True))


class TestAutoRollHeader(unittest.TestCase):
    def test_forwarding_slot_keeps_emission_unresolved(self):
        self.assertIsNone(autoroll_header_slot(False))
        self.assertEqual(autoroll_header_slot(True), 4)
        self.assertEqual(helper_levelled(HEADER_LEVEL, 2), ("log_header", False))

    def test_packet_scopes_the_threshold_rule_to_envlogger(self):
        root = Path(__file__).resolve().parents[1]
        path = root / "research/work-items/RE-001-dump-slot-method-names-115/records.json"
        logger = json.loads(path.read_text())["logger"]
        self.assertEqual(logger["helper_routing"]["emission_scope"], "EnvLogger")
        self.assertEqual(logger["autoroll_header"]["wrapped_slot"], 4)
        self.assertEqual(logger["autoroll_header"]["call_site"], "0x60570f8")
        self.assertEqual(logger["autoroll_header"]["downstream_emission"], "unresolved")


class TestGetPrintableOptions(unittest.TestCase):
    def test_factories_format(self):
        fn, result = get_printable_options("BlockBasedTableFactory")
        self.assertEqual(fn, 0x60DA1F0)
        self.assertEqual(result, "formatted")
        fn, result = get_printable_options("CuckooTableFactory")
        self.assertEqual(fn, 0x615ACA0)
        self.assertEqual(result, "formatted")
        fn, result = get_printable_options("PlainTableFactory")
        self.assertEqual(fn, 0x6192D70)
        self.assertEqual(result, "formatted")

    def test_base_cache_is_empty(self):
        fn, result = get_printable_options("Cache")
        self.assertEqual(fn, BASE_GET_PRINTABLE_OPTIONS)
        self.assertEqual(result, "")

    def test_lru_formats(self):
        fn, result = get_printable_options("LRUCache")
        self.assertEqual(fn, 0x5D3F210)
        self.assertEqual(result, "formatted")

    def test_charged_and_wrapper_inherit_empty_default(self):
        for cls in ("ChargedCache", "CacheWrapper"):
            fn, result = get_printable_options(cls)
            self.assertEqual(fn, BASE_GET_PRINTABLE_OPTIONS)
            self.assertEqual(result, "")

    def test_secondary_adapter_delegates(self):
        fn, result = get_printable_options("CacheWithSecondaryAdapter")
        self.assertEqual(fn, 0x5D42460)
        self.assertEqual(result, "delegated")

    def test_sharded_shares_lru_formatter(self):
        fn, result = get_printable_options("ShardedCache<LRUCacheShard>")
        self.assertEqual(fn, 0x5D3F210)
        self.assertEqual(result, "formatted")


class TestCacheName(unittest.TestCase):
    def test_lru_and_charged_names(self):
        self.assertEqual(cache_name("LRUCache"), "LRUCache")
        self.assertEqual(cache_name("ChargedCache"), "ChargedCache")

    def test_secondary_adapter_delegates(self):
        self.assertEqual(cache_name("CacheWithSecondaryAdapter"), "delegate")

    def test_base_cache_name_is_pure_virtual(self):
        with self.assertRaises(ValueError):
            cache_name("Cache")


class TestBlobCacheOptionsGuard(unittest.TestCase):
    def test_base_default_gives_empty_string(self):
        self.assertEqual(blob_cache_options(BASE_GET_PRINTABLE_OPTIONS), "")

    def test_override_calls_slot_25(self):
        self.assertEqual(blob_cache_options(0x5D3F210), "formatted")
        self.assertEqual(blob_cache_options(0x5D42460), "formatted")


class TestCollectorToString(unittest.TestCase):
    def test_base_tostring_takes_name_fast_path(self):
        path, target = collector_to_string(BASE_TOSTRING)
        self.assertEqual(path, "name_fast_path")
        self.assertEqual(target, "slot_14_name")

    def test_compact_on_deletion_calls_its_override(self):
        path, target = collector_to_string_for_class(
            "CompactOnDeletionCollectorFactory")
        self.assertEqual(path, "call_slot20")
        self.assertEqual(target, 0x61FB370)

    def test_other_override_calls_slot_20(self):
        self.assertEqual(collector_to_string(0x61FB370),
                         ("call_slot20", 0x61FB370))


class TestHostGate(unittest.TestCase):
    def test_below_ten_dumps(self):
        self.assertEqual(host_dump_gate(0), "dump")
        self.assertEqual(host_dump_gate(9), "dump")

    def test_ten_or_more_skips(self):
        self.assertEqual(host_dump_gate(10), "skip")
        self.assertEqual(host_dump_gate(42), "skip")


class TestVtableSlots(unittest.TestCase):
    def test_logger_slots(self):
        self.assertEqual(vtable_slot("EnvLogger", 3), 0x5FCC200)
        self.assertEqual(vtable_slot("EnvLogger", 5), 0x5FCD400)
        self.assertEqual(vtable_slot("EnvLogger", 8), 0x5FCC220)
        self.assertEqual(vtable_slot("EnvLogger", 2), 0x5FCC410)
        self.assertEqual(vtable_slot("AutoRollLogger", 3), 0x6057000)
        self.assertEqual(vtable_slot("AutoRollLogger", 8), 0x60552E0)
        # Close and the leveled Logv are shared by both loggers.
        self.assertEqual(vtable_slot("AutoRollLogger", 2),
                         vtable_slot("EnvLogger", 2))
        self.assertEqual(vtable_slot("AutoRollLogger", 5),
                         vtable_slot("EnvLogger", 5))

    def test_destructor_roles_match_deleting_tails(self):
        root = Path(__file__).resolve().parents[1]
        path = root / "research/work-items/RE-001-dump-slot-method-names-115/records.json"
        logger = json.loads(path.read_text())["logger"]
        self.assertEqual(logger["slots"]["0"]["name"], "~EnvLogger (D1)")
        self.assertEqual(logger["slots"]["1"]["name"], "~EnvLogger (D0)")
        self.assertEqual(logger["destructor_roles"]["complete_object_slot"], 0)
        self.assertEqual(logger["destructor_roles"]["deleting_slot"], 1)

    def test_factory_and_collector_slots(self):
        self.assertEqual(vtable_slot("BlockBasedTableFactory", 4), 0x60DA1F0)
        self.assertEqual(vtable_slot("BlockBasedTableFactory", 14), 0x60B1D90)
        self.assertEqual(vtable_slot("BlockBasedTableFactory", 2), GET_OPTION)
        self.assertEqual(
            vtable_slot("CompactOnDeletionCollectorFactory", 20), 0x61FB370)
        self.assertEqual(
            vtable_slot("CompactOnDeletionCollectorFactory", 14), 0x61F9880)
        self.assertEqual(
            vtable_slot("CompactOnDeletionCollectorFactory", 19), 0x61FB010)


class TestGetOptionId(unittest.TestCase):
    def test_id_routes_to_get_id(self):
        self.assertEqual(get_option_route("id"), "get_id")

    def test_other_names_go_generic(self):
        self.assertEqual(get_option_route("block_size"), "generic")
        self.assertEqual(get_option_route("i"), "generic")
        self.assertEqual(get_option_route("idx"), "generic")


class TestNativeWidthExactness(unittest.TestCase):
    def test_exact_reads(self):
        for make in (lambda: logger_gate(True, 0),
                     lambda: logger_gate(1, 1.0),
                     lambda: helper_levelled("5", 0),
                     lambda: logger_close(1.0),
                     lambda: vtable_slot("LRUCache", True),
                     lambda: vtable_slot("LRUCache", -1),
                     lambda: blob_cache_options(True),
                     lambda: collector_to_string(1.0),
                     lambda: host_dump_gate(True),
                     lambda: get_option_route(b"id")):
            with self.assertRaises(ValueError):
                make()
        # Wide byte/count spellings wrap at native width.
        self.assertTrue(logger_gate(0x100, 0))
        self.assertEqual(logger_close(0x100), ("close_impl", True))
        self.assertEqual(host_dump_gate(1 << 64), "dump")
        # The returned slot-20 address is the normalized qword,
        # and an oversized vtable slot is a ValueError.
        self.assertEqual(collector_to_string((1 << 64) + 0x1234),
                         ("call_slot20", 0x1234))
        self.assertEqual(collector_to_string(-1),
                         ("call_slot20", (1 << 64) - 1))
        with self.assertRaises(ValueError):
            vtable_slot("LRUCache", 10 ** 6)



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('SLOTS', lambda: tool.vtable_slot('EnvLogger', 0)), ('HEADER_LEVEL', lambda: tool.helper_levelled(5, 0)), ('INFO_LEVEL', lambda: tool.helper_nolevel(0)), ('HOST_DUMP_MAX_CFS', lambda: tool.host_dump_gate(1)), ('NAMES', lambda: tool.cache_name('LRUCache')), ('BASE_TOSTRING', lambda: tool.collector_to_string(0))]
        for field, call in cases:
            saved = getattr(tool, field)
            delattr(tool, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(tool, field, saved)


class PinnedConstants0845Test(unittest.TestCase):
    def test_pinned_constants_refused_0845(self):
        # HOST_DUMP_MAX_CFS rebound to 0 flipped the dump gate to skip;
        # INFO/HEADER levels rebound re-gated the helpers at other levels;
        # SLOTS/NAMES/base defaults rebound returned other dispatch
        # addresses, names and arms. Deletion was already refused, but the
        # names could be rebound unchecked.
        from tools import dump_slot_method_names_115 as mod
        names = ('INFO_LEVEL', 'HEADER_LEVEL', 'HOST_DUMP_MAX_CFS', 'SLOTS',
                 'NAMES', 'BASE_GET_PRINTABLE_OPTIONS', 'BASE_TOSTRING')
        saved = {name: getattr(mod, name) for name in names}
        def refused():
            try:
                mod.vtable_slot('EnvLogger', 0)
            except ValueError as exc:
                assert 'not the pinned value' in str(exc), exc
            else:
                raise AssertionError('tampered constant accepted')
        try:
            for field in names:
                setattr(mod, field, object())
                try:
                    refused()
                finally:
                    setattr(mod, field, saved[field])
            mod.HOST_DUMP_MAX_CFS = 0
            try:
                refused()
            finally:
                mod.HOST_DUMP_MAX_CFS = saved['HOST_DUMP_MAX_CFS']
            del mod.SLOTS
            try:
                refused()
            finally:
                mod.SLOTS = saved['SLOTS']
        finally:
            for name, value in saved.items():
                setattr(mod, name, value)
        assert mod.INFO_LEVEL == 1
        assert mod.HEADER_LEVEL == 5
        assert mod.HOST_DUMP_MAX_CFS == 10
        assert mod.host_dump_gate(9) == 'dump'
        assert mod.host_dump_gate(10) == 'skip'
        assert mod.vtable_slot('EnvLogger', 0) == mod.SLOTS['EnvLogger'][0]


if __name__ == "__main__":
    unittest.main()
