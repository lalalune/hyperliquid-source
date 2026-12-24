"""Tests for tools/logger_vtable_115.py (RE-001, node #115).

Each test drives a model rule end-to-end (inputs through the model to
an observable output), grounded in the evidence packet
research/work-items/RE-001-logger-vtable-full-map-115/:
  - the vtable slot maps (vtables.tsv / records.json),
  - the level gates (slot 5 reads the own +0x11; slot 8 returns the
    wrapped logger's level when present),
  - the Logv write path (timestamp format, trailing newline, dirty
    flag, cached-size refresh threshold 0x4c4b3f),
  - the rollover triggers (size >= +0xd8, time check),
  - the writer error contract and the CloseImpl error message,
  - the object sizes (EnvLogger 0x140 in a 0x150 control block;
    AutoRollLogger 0x290).
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import logger_vtable_115 as m


class TestSlotMaps(unittest.TestCase):
    def test_destructor_roles(self):
        for table, cls in ((m.ENVLOGGER_VTABLE, "EnvLogger"),
                           (m.AUTOROLL_VTABLE, "AutoRollLogger")):
            self.assertEqual(m.slot_name(table, 0), f"~{cls} (D1)")
            self.assertEqual(m.slot_name(table, 1), f"~{cls} (D0)")

    def test_both_vtables_have_11_slots(self):
        self.assertEqual(len(m.ENVLOGGER_SLOTS), 11)
        self.assertEqual(len(m.AUTOROLL_SLOTS), 11)
        for slots in (m.ENVLOGGER_SLOTS, m.AUTOROLL_SLOTS):
            self.assertEqual(sorted(slots), list(range(11)))

    def test_shared_slots(self):
        # Close (2) and the leveled Logv (5) are the same function in
        # both vtables.
        for slot in m.SHARED_SLOTS:
            self.assertEqual(m.slot_fn(m.ENVLOGGER_VTABLE, slot),
                             m.slot_fn(m.AUTOROLL_VTABLE, slot))
        self.assertEqual(m.slot_fn(m.ENVLOGGER_VTABLE, 2), 0x5FCC410)
        self.assertEqual(m.slot_fn(m.ENVLOGGER_VTABLE, 5), 0x5FCD400)

    def test_overridden_slots_differ(self):
        # Every slot except 2 and 5 has a distinct AutoRollLogger body.
        for slot in range(11):
            if slot in m.SHARED_SLOTS:
                continue
            self.assertNotEqual(
                m.slot_fn(m.ENVLOGGER_VTABLE, slot),
                m.slot_fn(m.AUTOROLL_VTABLE, slot),
                f"slot {slot} should be overridden")

    def test_slot_names(self):
        self.assertEqual(m.slot_name(m.ENVLOGGER_VTABLE, 4),
                         "Logv(const char*, va_list)")
        self.assertEqual(m.slot_name(m.ENVLOGGER_VTABLE, 6),
                         "GetLogFileSize() const")
        self.assertEqual(m.slot_name(m.AUTOROLL_VTABLE, 4),
                         "Logv(const char*, va_list)")
        self.assertEqual(m.slot_name(m.AUTOROLL_VTABLE, 10), "CloseImpl()")
        # Slots 11+ are unpinned.
        self.assertIsNone(m.slot_name(m.ENVLOGGER_VTABLE, 11))
        self.assertIsNone(m.slot_fn(m.AUTOROLL_VTABLE, 12))
        self.assertIsNone(m.slot_name(0xDEADBEEF, 0))

    def test_vtable_addresses(self):
        self.assertEqual(m.ENVLOGGER_VTABLE, 0x64CDA68)
        self.assertEqual(m.AUTOROLL_VTABLE, 0x64D1F00)


class TestLevelGates(unittest.TestCase):
    def test_gate_drops_below_level(self):
        # log_level_ = ERROR (3, the factory default): DEBUG/INFO/WARN
        # fail initial admission, while ERROR/FATAL/HEADER pass it.
        for level in (m.DEBUG_LEVEL, m.INFO_LEVEL, m.WARN_LEVEL):
            self.assertFalse(m.level_gate(m.ERROR_LEVEL, level))
        for level in (m.ERROR_LEVEL, m.FATAL_LEVEL, m.HEADER_LEVEL):
            self.assertTrue(m.level_gate(m.ERROR_LEVEL, level))

    def test_gate_at_info_admits_all_but_debug(self):
        self.assertFalse(m.level_gate(m.INFO_LEVEL, m.DEBUG_LEVEL))
        for level in (m.INFO_LEVEL, m.WARN_LEVEL, m.ERROR_LEVEL,
                      m.FATAL_LEVEL, m.HEADER_LEVEL):
            self.assertTrue(m.level_gate(m.INFO_LEVEL, level))

    def test_logheader_forwards_at_info(self):
        # EnvLogger LogHeader forwards with level 1; it is admitted iff
        # 1 >= log_level_.
        self.assertTrue(m.level_gate(m.INFO_LEVEL, 1))
        self.assertFalse(m.level_gate(m.WARN_LEVEL, 1))

    def test_envlogger_header_has_a_second_gate(self):
        self.assertTrue(m.level_gate(m.ERROR_LEVEL, m.HEADER_LEVEL))
        self.assertFalse(m.envlogger_emission_gate(m.ERROR_LEVEL, m.HEADER_LEVEL))
        self.assertTrue(m.envlogger_emission_gate(m.INFO_LEVEL, m.HEADER_LEVEL))

    def test_autoroll_downstream_emission_remains_unresolved(self):
        root = Path(__file__).resolve().parents[1]
        path = root / "research/work-items/RE-001-logger-vtable-full-map-115/records.json"
        gates = json.loads(path.read_text())["logger"]["level_gate"]
        self.assertEqual(gates["scope"], "initial slot-5 admission")
        self.assertEqual(gates["autoroll_header_forwarding_slot"], 4)
        self.assertEqual(gates["autoroll_downstream_emission"], "unresolved")

    def test_autoroll_get_level_prefers_wrapped(self):
        # Slot 8 returns the wrapped logger's level when present,
        # else the own +0x11.
        self.assertEqual(m.autoroll_get_log_level(2, 3), 2)
        self.assertEqual(m.autoroll_get_log_level(None, 3), 3)

    def test_autoroll_get_level_desync(self):
        # The #4315 discrepancy, resolved: slot 8 reports the wrapped
        # level while the shared slot-5 gate reads the own +0x11, so
        # the two can disagree -- the gate drops a level-2 message
        # even though slot 8 reports level 2.
        own, wrapped = 3, 2
        self.assertFalse(m.level_gate(own, 2))
        self.assertEqual(m.autoroll_get_log_level(wrapped, own), 2)

    def test_autoroll_set_level_updates_both(self):
        self.assertTrue(m.autoroll_set_log_level(True))
        self.assertFalse(m.autoroll_set_log_level(False))


class TestLogvWritePath(unittest.TestCase):
    def test_timestamp_prefix(self):
        line = m.timestamp_prefix(2026, 11, 8, 4, 5, 45, 123456, 789)
        self.assertEqual(line, "2026/11/08-04:05:45.123456 789 ")
        # The format pads each field: single-digit values are
        # zero-padded, the thread id is not.
        self.assertEqual(
            m.timestamp_prefix(2026, 1, 2, 3, 4, 5, 6, 7),
            "2026/01/02-03:04:05.000006 7 ")

    def test_ensure_trailing_newline(self):
        self.assertEqual(m.ensure_trailing_newline("abc\n"), "abc\n")
        self.assertEqual(m.ensure_trailing_newline("abc"), "abc\n")
        self.assertEqual(m.ensure_trailing_newline(""), "\n")

    def test_size_refresh_threshold(self):
        # Exactly at the threshold: no refresh (the binary uses >).
        self.assertFalse(m.size_refresh_needed(0x4C4B3F, 0))
        self.assertTrue(m.size_refresh_needed(0x4C4B40, 0))
        # Growth below the threshold does not refresh.
        self.assertFalse(m.size_refresh_needed(1000, 0))
        # A refresh resets the baseline, so the next small growth does
        # not refresh again.
        self.assertFalse(m.size_refresh_needed(0x4C4B40 + 100,
                                               0x4C4B40))

    def test_perf_timing_active(self):
        for level in (0, 1, 2):
            self.assertFalse(m.perf_timing_active(level))
        for level in (3, 4):
            self.assertTrue(m.perf_timing_active(level))

    def test_buffer_growth_doubles(self):
        self.assertEqual(m.buffer_growth(8, 8), 8)
        self.assertEqual(m.buffer_growth(8, 9), 16)
        self.assertEqual(m.buffer_growth(8, 100), 128)
        self.assertEqual(m.buffer_growth(1, 1), 1)

    def test_buffer_growth_requires_initialized_capacity(self):
        with self.assertRaises(ValueError):
            m.buffer_growth(0, 1)
        with self.assertRaises(ValueError):
            m.buffer_growth(-1, 1)


class TestRollover(unittest.TestCase):
    def test_size_gate(self):
        self.assertTrue(m.roll_needed(1000, 1000, False))
        self.assertTrue(m.roll_needed(1001, 1000, False))
        self.assertFalse(m.roll_needed(999, 1000, False))

    def test_no_size_roll_when_zero(self):
        # log_max_size == 0 means no size roll, whatever the size.
        self.assertFalse(m.roll_needed(10 ** 9, 0, False))

    def test_time_gate(self):
        self.assertTrue(m.roll_needed(0, 0, True))
        self.assertFalse(m.roll_needed(0, 0, False))

    def test_either_gate_rolls(self):
        self.assertTrue(m.roll_needed(5, 1000, True))
        self.assertTrue(m.roll_needed(2000, 1000, False))


class TestWriterAndClose(unittest.TestCase):
    def test_writer_previous_error(self):
        code, msg = m.writer_append(True)
        self.assertEqual(code, m.K_IO_ERROR)
        self.assertEqual(msg, "Writer has previous error.")
        self.assertEqual(m.writer_append(False), (0, ""))

    def test_close_error_message(self):
        self.assertEqual(
            m.close_error_message("disk full"),
            "Close of log file failed with error:disk full")

    def test_close_idempotent(self):
        # Already closed: CloseImpl is not called again.
        called, closed = m.close_impl(True)
        self.assertFalse(called)
        self.assertTrue(closed)
        # Open: CloseImpl runs and closed_ becomes set.
        called, closed = m.close_impl(False)
        self.assertTrue(called)
        self.assertTrue(closed)

    def test_autoroll_close_impl(self):
        self.assertEqual(m.autoroll_close_impl(False), "OK")
        self.assertEqual(m.autoroll_close_impl(True),
                         "delegated to wrapped Close")

    def test_autoroll_get_file_size(self):
        self.assertEqual(m.autoroll_get_log_file_size(False, 123), 0)
        self.assertEqual(m.autoroll_get_log_file_size(True, 123), 123)


class TestLayouts(unittest.TestCase):
    def test_object_sizes(self):
        self.assertEqual(m.ENVLOGGER_SIZE, 0x140)
        self.assertEqual(m.ENVLOGGER_CONTROL_BLOCK_SIZE, 0x150)
        self.assertEqual(m.AUTOROLL_SIZE, 0x290)
        # EnvLogger sits at control+0x10 inside its control block.
        self.assertEqual(m.ENVLOGGER_CONTROL_BLOCK_SIZE
                         - m.ENVLOGGER_SIZE, 0x10)

    def test_envlogger_offsets(self):
        self.assertEqual(m.ENVLOGGER_OFF["closed_"], 0x10)
        self.assertEqual(m.ENVLOGGER_OFF["log_level_"], 0x11)
        self.assertEqual(m.ENVLOGGER_OFF["cached_size"], 0x98)
        self.assertEqual(m.ENVLOGGER_OFF["mutex"], 0x108)
        self.assertEqual(m.ENVLOGGER_OFF["last_size"], 0x130)
        self.assertEqual(m.ENVLOGGER_OFF["dirty"], 0x138)

    def test_autoroll_offsets(self):
        self.assertEqual(m.AUTOROLL_OFF["logger_"], 0xB8)
        self.assertEqual(m.AUTOROLL_OFF["log_max_size"], 0xD8)
        self.assertEqual(m.AUTOROLL_OFF["time_to_roll"], 0xE0)
        self.assertEqual(m.AUTOROLL_OFF["headers"], 0xF0)
        self.assertEqual(m.AUTOROLL_OFF["header_count"], 0x100)
        self.assertEqual(m.AUTOROLL_OFF["mutex"], 0x268)

    def test_constants(self):
        self.assertEqual(m.SIZE_REFRESH_THRESHOLD, 0x4C4B3F)
        self.assertEqual(m.K_IO_ERROR, 5)
        self.assertEqual(m.TIMESTAMP_FORMAT,
                         "%04d/%02d/%02d-%02d:%02d:%02d.%06d %llu ")
        self.assertEqual(m.ARTIFACT_SHA256,
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")


class TestNativeWidth(unittest.TestCase):
    def test_level_gate_reads_level_byte(self):
        self.assertTrue(m.level_gate(0x100 + 3, m.HEADER_LEVEL))
        self.assertFalse(m.level_gate(0x100 + 3, m.WARN_LEVEL))
        self.assertTrue(m.envlogger_emission_gate(
            0x100 + 1, m.HEADER_LEVEL))
        self.assertEqual(m.autoroll_get_log_level(0x100 + 2, "bogus"), 2)
        self.assertEqual(m.autoroll_get_log_level(None, 0x100 + 3), 3)
        for bad in (lambda: m.level_gate(True, 5),
                    lambda: m.level_gate(3, True),
                    lambda: m.autoroll_get_log_level(True, 3)):
            with self.assertRaises(ValueError):
                bad()

    def test_roll_needed_reads_qword_sizes(self):
        self.assertFalse(m.roll_needed(2 ** 64 + 5, 10, False))
        self.assertFalse(m.roll_needed(2 ** 64 + 100, 2 ** 64, False))
        self.assertTrue(m.roll_needed(2 ** 64 + 1000, 1000, False))
        self.assertTrue(m.roll_needed("bogus", "bogus", True))
        for bad in (lambda: m.roll_needed(True, 10, False),
                    lambda: m.roll_needed(10, True, False)):
            with self.assertRaises(ValueError):
                bad()

    def test_size_refresh_exact_and_wrapped(self):
        self.assertTrue(m.size_refresh_needed(
            2 ** 64 + 0x4C4B40, 2 ** 64))
        self.assertFalse(m.size_refresh_needed(
            2 ** 64 + 0x4C4B3F, 2 ** 64))
        for bad in (lambda: m.size_refresh_needed(True, 0),
                    lambda: m.size_refresh_needed(10, 2.5)):
            with self.assertRaises(ValueError):
                bad()

    def test_slot_lookup_reads_vtable_qword(self):
        self.assertEqual(
            m.slot_name(2 ** 64 + m.ENVLOGGER_VTABLE, 4),
            "Logv(const char*, va_list)")
        self.assertEqual(
            m.slot_fn(2 ** 64 + m.AUTOROLL_VTABLE, 10), 0x60551D0)
        self.assertIsNone(m.slot_name(0xDEADBEEF, "bogus"))
        for bad in (lambda: m.slot_name(True, 0),
                    lambda: m.slot_name(m.ENVLOGGER_VTABLE, True)):
            with self.assertRaises(ValueError):
                bad()

    def test_file_size_perf_and_buffer_exact(self):
        self.assertEqual(
            m.autoroll_get_log_file_size(True, 2 ** 64 + 123), 123)
        self.assertEqual(m.autoroll_get_log_file_size(False, "bogus"), 0)
        for bad in (lambda: m.autoroll_get_log_file_size(True, True),
                    lambda: m.perf_timing_active(True),
                    lambda: m.perf_timing_active(2.5),
                    lambda: m.buffer_growth(True, 8),
                    lambda: m.buffer_growth(8, True)):
            with self.assertRaises(ValueError):
                bad()


class TestLevelByteAndExactFlags(unittest.TestCase):
    def test_level_argument_read_as_byte(self):
        # sil == 0 for 256: DEBUG does not pass an ERROR gate.
        self.assertFalse(m.level_gate(m.ERROR_LEVEL, 256))
        self.assertTrue(m.level_gate(m.ERROR_LEVEL, 256 + m.ERROR_LEVEL))
        # 261 is HEADER at byte width, so the second INFO gate applies.
        self.assertFalse(m.envlogger_emission_gate(m.ERROR_LEVEL, 261))
        self.assertTrue(m.envlogger_emission_gate(m.INFO_LEVEL, 261))

    def test_boolean_flags_must_be_exact_bools(self):
        for bad in ("false", 1, 256, None):
            with self.assertRaises(ValueError):
                m.writer_append(bad)
            with self.assertRaises(ValueError):
                m.close_impl(bad)
            with self.assertRaises(ValueError):
                m.roll_needed(0, 0, bad)
            with self.assertRaises(ValueError):
                m.autoroll_set_log_level(bad)
            with self.assertRaises(ValueError):
                m.autoroll_close_impl(bad)
            with self.assertRaises(ValueError):
                m.autoroll_get_log_file_size(bad, 123)
        # Genuine bools and unread arms behave as before.
        self.assertEqual(m.writer_append(False), (0, ""))
        self.assertEqual(m.close_impl(True), (False, True))
        self.assertTrue(m.roll_needed("bogus", "bogus", True))
        self.assertEqual(m.autoroll_get_log_file_size(False, "bogus"), 0)


class TestTimestampNativeWidth(unittest.TestCase):
    def test_timestamp_fields_wrap_at_native_width(self):
        # Normal fields are unchanged.
        self.assertEqual(
            m.timestamp_prefix(2026, 11, 8, 4, 5, 45, 123456, 789),
            "2026/11/08-04:05:45.123456 789 ")
        # %d fields are signed dwords: 2**31 wraps negative and
        # 2**32 + 2026 reads back as 2026.
        self.assertEqual(
            m.timestamp_prefix(2 ** 31, 1, 2, 3, 4, 5, 6, 7),
            "-2147483648/01/02-03:04:05.000006 7 ")
        self.assertEqual(
            m.timestamp_prefix(2 ** 32 + 2026, 1, 2, 3, 4, 5,
                               2 ** 32 + 6, 7),
            "2026/01/02-03:04:05.000006 7 ")
        # %llu thread id is a qword: -1 is the all-ones qword
        # and 2**64 wraps to 0.
        self.assertEqual(
            m.timestamp_prefix(2026, 1, 2, 3, 4, 5, 6, -1),
            "2026/01/02-03:04:05.000006 18446744073709551615 ")
        self.assertEqual(
            m.timestamp_prefix(2026, 1, 2, 3, 4, 5, 6, 2 ** 64),
            "2026/01/02-03:04:05.000006 0 ")
        for bad in (lambda: m.timestamp_prefix(True, 1, 2, 3, 4, 5, 6, 7),
                    lambda: m.timestamp_prefix(2026, 1, 2, 3, 4, 5, 6, True)):
            with self.assertRaises(ValueError):
                bad()




import unittest as _unittest_2015
def _pinned_constants_refused_2015():
    # HEADER_LEVEL rebound to 2 suppressed WARN at a WARN threshold;
    # INFO_LEVEL deleted was never read on the non-HEADER arm.
    import logger_vtable_115 as mod
    names = ('INFO_LEVEL', 'HEADER_LEVEL', 'SIZE_REFRESH_THRESHOLD',
             'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.envlogger_emission_gate(2, 2)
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
        mod.HEADER_LEVEL = 2
        try:
            refused()
        finally:
            mod.HEADER_LEVEL = saved['HEADER_LEVEL']
        del mod.INFO_LEVEL
        try:
            refused()
        finally:
            mod.INFO_LEVEL = saved['INFO_LEVEL']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.envlogger_emission_gate(2, 2) is True
    assert mod.envlogger_emission_gate(1, 5) is True
    assert mod.envlogger_emission_gate(2, 5) is False
    assert mod.envlogger_emission_gate(2, 1) is False
    assert mod.size_refresh_needed(0x4C4B40, 0) is True
    assert mod.size_refresh_needed(0x4C4B3F, 0) is False



class PinnedConstantsRefused2015(_unittest_2015.TestCase):
    def test_pinned_constants_refused_2015(self):
        _pinned_constants_refused_2015()

if __name__ == "__main__":
    unittest.main()
