"""Tests for the node #115 StatisticsImpl stats_level_ model (RE-001).

Every expectation is grounded in the pinned binary evidence
(research/work-items/RE-001-stats-level-byte-115/): the ctor write,
the four gate compares, the timed-lock helpers and the factories.
Run directly (pytest is not installed on this VM):
    python3 tests/test_stats_level_byte_115.py
"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import stats_level_byte_115 as m


class TestStatsLevelEnum(unittest.TestCase):
    def test_values(self):
        self.assertEqual(
            [m.K_DISABLE_ALL, m.K_EXCEPT_HISTOGRAM_OR_TIMERS,
             m.K_EXCEPT_TIMERS, m.K_EXCEPT_DETAILED_TIMERS,
             m.K_EXCEPT_TIME_FOR_MUTEX, m.K_ALL],
            [0, 1, 2, 3, 4, 5])

    def test_names(self):
        self.assertEqual(m.level_name(3), "kExceptDetailedTimers")
        self.assertEqual(m.level_name(5), "kAll")
        self.assertEqual(m.level_name(0), "kDisableAll")

    def test_level_name_reads_level_as_one_byte(self):
        # Same movzbl byte as the gates: 256 and -256 are byte 0.
        self.assertEqual(m.level_name(256), "kDisableAll")
        self.assertEqual(m.level_name(-256), "kDisableAll")
        self.assertEqual(m.level_name(261), "kAll")

    def test_default_is_not_max(self):
        # The correction to #3572/#3396: the ctor writes 3, the header
        # default, not the maximum (kAll is 5).
        self.assertEqual(m.LEVEL_DEFAULT, 3)
        self.assertEqual(m.LEVEL_MAX, 5)
        self.assertLess(m.LEVEL_DEFAULT, m.LEVEL_MAX)

    def test_ctor_write_site(self):
        self.assertEqual(m.CTOR_WRITE_SITE, 0x6071A32)
        self.assertEqual(m.CTOR_WRITE_VALUE, 3)
        self.assertEqual(m.CTOR_FDE, (0x6071A00, 0x6071B60))
        self.assertEqual(m.LEVEL_OFFSET, 0x20)
        self.assertEqual(m.STATISTICS_VTABLE, 0x64D2D88)


class TestGates(unittest.TestCase):
    def test_record_tick_gate(self):
        # 0x606fba0: level != 0 and id <= 0xb1.
        self.assertFalse(m.record_tick_allowed(0, 0))
        self.assertTrue(m.record_tick_allowed(1, 0))
        self.assertTrue(m.record_tick_allowed(1, 0xB1))
        self.assertFalse(m.record_tick_allowed(1, 0xB2))
        self.assertTrue(m.record_tick_allowed(5, 0xB1))

    def test_record_hist_gate(self):
        # 0x606fef0 / 0x606ffd0: level > 1.
        self.assertFalse(m.record_hist_allowed(0))
        self.assertFalse(m.record_hist_allowed(1))
        self.assertTrue(m.record_hist_allowed(2))
        self.assertTrue(m.record_hist_allowed(5))

    def test_forwarder_gate(self):
        # 0x5d48960: level > 2, then tail-jump to slot 0xd8.
        self.assertFalse(m.forwarder_allowed(2))
        self.assertTrue(m.forwarder_allowed(3))
        self.assertTrue(m.forwarder_allowed(5))

    def test_gates_read_level_as_one_byte(self):
        # The level is the single byte at +0x20, loaded with movzbl:
        # values past 255 wrap to that byte before the gate compares.
        self.assertFalse(m.record_tick_allowed(256, 0))   # byte 0
        self.assertTrue(m.record_tick_allowed(257, 0))    # byte 1
        self.assertFalse(m.record_tick_allowed(-256, 0))  # byte 0
        self.assertFalse(m.record_hist_allowed(257))       # byte 1
        self.assertTrue(m.record_hist_allowed(258))        # byte 2
        self.assertFalse(m.forwarder_allowed(258))         # byte 2
        self.assertTrue(m.forwarder_allowed(259))          # byte 3
        self.assertFalse(m.timed_lock_allowed(True, True, 260, 52))
        self.assertTrue(m.timed_lock_allowed(True, True, 261, 52))

    def test_timed_lock_gate(self):
        # 0x606ca40/0x606ccb0/0x606cf20: stats+clock non-null, level > 4,
        # code == 52 (DB_MUTEX_WAIT_MICROS).
        self.assertTrue(m.timed_lock_allowed(True, True, 5, 52))
        self.assertFalse(m.timed_lock_allowed(True, True, 4, 52))
        self.assertFalse(m.timed_lock_allowed(True, True, 5, 51))
        self.assertFalse(m.timed_lock_allowed(False, True, 5, 52))
        self.assertFalse(m.timed_lock_allowed(True, False, 5, 52))
        self.assertEqual(m.DB_MUTEX_WAIT_MICROS, 52)
        self.assertEqual(m.GATE_TIMED_CODE, 0x34)


class TestStatistics(unittest.TestCase):
    def test_factory_defaults(self):
        s = m.build_statistics()
        self.assertEqual(s.level, 3)
        self.assertIsNone(s.delegate)
        self.assertEqual(s.ticks, {})
        self.assertEqual(s.hists, {})

    def test_set_get_level_roundtrip(self):
        s = m.build_statistics()
        for level in range(6):
            s.set_stats_level(level)
            self.assertEqual(s.get_stats_level(), level)
        with self.assertRaises(ValueError):
            s.set_stats_level(6)
        with self.assertRaises(ValueError):
            s.set_stats_level(-1)

    def test_tick_end_to_end(self):
        s = m.build_statistics()  # level 3
        self.assertTrue(s.record_tick(10, 7))
        self.assertEqual(s.ticks[10], 7)
        s.set_stats_level(0)
        self.assertFalse(s.record_tick(10, 7))
        self.assertEqual(s.ticks[10], 7)
        self.assertFalse(s.record_tick(0xB2, 1))  # id bound
        s.set_stats_level(1)
        self.assertTrue(s.record_tick(0xB1, 1))

    def test_hist_end_to_end(self):
        s = m.build_statistics()
        self.assertTrue(s.record_hist(2, 15))
        self.assertEqual(s.hists[2], [15])
        s.set_stats_level(1)
        self.assertFalse(s.record_hist(2, 15))
        self.assertEqual(s.hists[2], [15])
        # The forwarder needs level > 2.
        self.assertFalse(s.record_in_histogram(2, 25))
        s.set_stats_level(3)
        self.assertTrue(s.record_in_histogram(2, 25))
        self.assertEqual(s.hists[2], [15, 25])

    def test_delegate_forward(self):
        inner = m.build_statistics()
        outer = m.build_statistics(delegate=inner)
        self.assertTrue(outer.record_tick(5, 3))
        self.assertEqual(inner.ticks[5], 3)
        # The delegate forward for histograms is id-gated at 0x33.
        self.assertTrue(outer.record_hist(0x33, 9))
        self.assertEqual(inner.hists[0x33], [9])
        self.assertTrue(outer.record_hist(0x34, 9))
        self.assertNotIn(0x34, inner.hists)


class TestTimedHelpers(unittest.TestCase):
    def _setup(self, level=5, code=52):
        s = m.build_statistics()
        s.set_stats_level(level)
        clock = m.FakeClock()
        clock.advance(1)  # Nonzero start enables the second clock read.
        return s, clock

    def test_mutex_lock_timed(self):
        s, clock = self._setup()
        mu = m.InstrumentedMutex(stats=s, clock=clock, code=52)
        kind, elapsed = mu.lock(wait_micros=250)
        self.assertEqual((kind, elapsed), ("timed", 250))
        self.assertEqual(s.ticks[52], 250)
        self.assertTrue(mu.locked)
        mu.unlock()
        self.assertFalse(mu.locked)

    def test_mutex_lock_plain_paths(self):
        # Level 4: plain (no timing, no tick).
        s, clock = self._setup(level=4)
        mu = m.InstrumentedMutex(stats=s, clock=clock, code=52)
        self.assertEqual(mu.lock(), ("plain", 0))
        self.assertNotIn(52, s.ticks)
        # Wrong code: plain even at kAll.
        s2, clock2 = self._setup()
        mu2 = m.InstrumentedMutex(stats=s2, clock=clock2, code=51)
        self.assertEqual(mu2.lock(wait_micros=100), ("plain", 0))
        self.assertNotIn(51, s2.ticks)
        # No stats: plain.
        mu3 = m.InstrumentedMutex(stats=None, clock=clock2, code=52)
        self.assertEqual(mu3.lock(wait_micros=100), ("plain", 0))
        # No clock: plain.
        mu4 = m.InstrumentedMutex(stats=s2, clock=None, code=52)
        self.assertEqual(mu4.lock(wait_micros=100), ("plain", 0))

    def test_condvar_wait(self):
        s, clock = self._setup()
        cv = m.InstrumentedCondVar(stats=s, clock=clock, code=52)
        self.assertEqual(cv.wait(wait_micros=80), ("timed", 80))
        self.assertEqual(s.ticks[52], 80)
        s.set_stats_level(4)
        self.assertEqual(cv.wait(wait_micros=80), ("plain", 0))
        self.assertEqual(s.ticks[52], 80)

    def test_condvar_timedwait(self):
        s, clock = self._setup()
        cv = m.InstrumentedCondVar(stats=s, clock=clock, code=52)
        self.assertEqual(cv.timed_wait(1_500_000, wait_micros=40),
                         ("timed", 40))
        self.assertEqual(s.ticks[52], 40)


    def test_ids_and_code_read_at_dword_width(self):
        # recordTick: cmp $0xb1,%esi/ja (606fba8); recordHistogram
        # delegate gate: cmp $0x33,%ebx/ja (606ff5a); timed helpers:
        # cmpl $0x34,stats_code_ (606cafd / 606cd6d). All dword reads,
        # so values past 2**32 wrap before the compares and storage.
        self.assertTrue(m.record_tick_allowed(1, 2**32 + 5))
        self.assertTrue(m.record_tick_allowed(1, -(2**32) + 5))
        self.assertFalse(m.record_tick_allowed(1, 2**32 + 0xB2))
        self.assertTrue(m.timed_lock_allowed(True, True, 5, 2**32 + 52))
        self.assertFalse(m.timed_lock_allowed(True, True, 5, 2**32 + 51))
        inner = m.build_statistics()
        outer = m.build_statistics(delegate=inner)
        self.assertTrue(outer.record_tick(2**32 + 5, 3))
        self.assertEqual(outer.ticks, {5: 3})
        self.assertEqual(inner.ticks, {5: 3})
        self.assertTrue(outer.record_hist(2**32 + 2, 15))
        self.assertEqual(outer.hists, {2: [15]})
        self.assertEqual(inner.hists, {2: [15]})
        s, clock = self._setup()
        mu = m.InstrumentedMutex(stats=s, clock=clock, code=2**32 + 52)
        self.assertEqual(mu.lock(wait_micros=10), ("timed", 10))
        self.assertEqual(s.ticks, {52: 10})

    def test_timed_elapsed_reads_qword_width(self):
        # Mutex 0x606ca40 / condvar 0x606ccb0: the clock reading is a
        # qword in %rax (call *0xa0(%rax) at 606cbd7 / 606ce47, stored
        # at 606cbe0 / 606ce50) and elapsed is a qword subtraction
        # (sub %rbx,%rax at 606cc0a / 606ce7a). A wait past 2**64, or
        # a negative wait, wraps instead of reporting the plain
        # Python difference, and the fake clock itself wraps.
        s, clock = self._setup()
        mu = m.InstrumentedMutex(stats=s, clock=clock, code=52)
        self.assertEqual(mu.lock(wait_micros=2**64 + 250), ("timed", 250))
        self.assertEqual(clock.now_micros(), 251)
        self.assertEqual(s.ticks[52], 250)
        cv = m.InstrumentedCondVar(stats=s, clock=clock, code=52)
        self.assertEqual(cv.wait(wait_micros=-1), ("timed", 2**64 - 1))
        self.assertEqual(clock.now_micros(), 250)
        self.assertEqual(s.ticks[52], 249)
        # Crossing the wrap boundary: elapsed stays the small wait,
        # the clock reading wraps to 15.
        clock.advance(2**64 - 260)
        self.assertEqual(clock.now_micros(), 2**64 - 10)
        self.assertEqual(mu.lock(wait_micros=25), ("timed", 25))
        self.assertEqual(clock.now_micros(), 15)
        # In-range waits are unchanged.
        self.assertEqual(cv.wait(wait_micros=80), ("timed", 80))
        self.assertEqual(clock.now_micros(), 95)

    def test_zero_start_skips_report_after_wait(self):
        class CountingClock(m.FakeClock):
            reads = 0

            def now_micros(self):
                self.reads += 1
                return super().now_micros()

        for method in ("lock", "wait", "timed_wait"):
            with self.subTest(method=method):
                s, _ = self._setup()
                clock = CountingClock()
                mu = m.InstrumentedMutex(s, clock, 52)
                cv = m.InstrumentedCondVar(s, clock, 52)
                run = {"lock": mu.lock, "wait": cv.wait,
                       "timed_wait": lambda micros: cv.timed_wait(10, micros)}[method]
                self.assertEqual(run(7), ("plain", 0))
                self.assertEqual((clock.reads, clock.now), (1, 7))
                self.assertEqual(mu.locked, method == "lock")
                self.assertEqual(mu.wait_micros, 0)
                self.assertEqual(s.ticks, {})
                if mu.locked:
                    mu.unlock()
                # Ending at zero still records elapsed time.
                self.assertEqual(run(-7), ("timed", 2**64 - 7))
                self.assertEqual((clock.reads, clock.now), (3, 0))
                self.assertEqual(s.ticks, {52: 2**64 - 7})

    def test_two_timed_waits_wrap_counters(self):
        s, clock = self._setup()
        mu = m.InstrumentedMutex(s, clock, 52)
        self.assertEqual(mu.lock(-2), ("timed", 2**64 - 2))
        mu.unlock()
        self.assertEqual(mu.lock(4), ("timed", 4))
        self.assertEqual(mu.wait_micros, 2)
        self.assertEqual(s.ticks, {52: 2})

    def test_split_microseconds(self):
        self.assertEqual(m.split_microseconds(0), (0, 0))
        self.assertEqual(m.split_microseconds(999999), (0, 999999))
        self.assertEqual(m.split_microseconds(1000000), (1, 0))
        self.assertEqual(m.split_microseconds(1500000), (1, 500000))
        self.assertEqual(m.split_microseconds(123456789),
                         (123, 456789))

    def test_split_microseconds_reads_qword_width(self):
        # 0x60d55f0: movabs $0x431bde82d7b634db,%rax (60d560a),
        # mul %rsi (60d5614), shr $0x12,%rdx (60d5617),
        # imul $0xf4240,%rdx,%rdx (60d561f), sub %rdx,%rsi (60d5626).
        # %rsi is a qword, so the microsecond count wraps at 64 bits
        # before the split in both the plain and magic models.
        self.assertEqual(m.split_microseconds(2**64 + 1500000),
                         (1, 500000))
        self.assertEqual(m.split_microseconds_magic(2**64 + 1500000),
                         (1, 500000))
        self.assertEqual(m.split_microseconds(2 * 2**64 + 999999),
                         (0, 999999))
        self.assertEqual(m.split_microseconds(-1),
                         (18446744073709, 551615))
        self.assertEqual(m.split_microseconds_magic(-1),
                         (18446744073709, 551615))
        self.assertEqual(m.split_microseconds(2**64 - 1),
                         (18446744073709, 551615))
        # In-range values are unchanged.
        self.assertEqual(m.split_microseconds(1500000), (1, 500000))
        self.assertEqual(m.split_microseconds_magic(1500000),
                         (1, 500000))

    def test_split_magic_matches_plain(self):
        rng = random.Random(20261107)
        for _ in range(200):
            v = rng.randrange(0, 10 ** 12)
            self.assertEqual(m.split_microseconds_magic(v),
                             m.split_microseconds(v))

    def test_tls_once(self):
        once = m.TlsOnce()
        self.assertTrue(once.ensure())
        self.assertFalse(once.ensure())
        self.assertFalse(once.ensure())
        self.assertEqual(once.calls, 3)
        self.assertTrue(once.initialized)


class TestCensusConstants(unittest.TestCase):
    def test_census(self):
        self.assertEqual(m.MARKED_FDES, 62)
        self.assertEqual(m.LEVEL_WRITES, 1)
        self.assertEqual(m.LEVEL_READS, 9)
        self.assertEqual(m.MOVB_STORES_BINARY_WIDE, 16889)
        self.assertEqual(m.MOVZBL_LOADS_BINARY_WIDE, 11335)
        self.assertEqual(m.TIMER_CALLS["mutex-lock"], 244)
        self.assertEqual(m.TIMER_CALLS["condvar-wait"], 27)
        self.assertEqual(m.TIMER_CALLS["condvar-timedwait"], 3)
        self.assertEqual(m.TIMER_CALLS["tls-init"], 500)
        self.assertEqual(sum(m.TIMER_CALLS.values()), 779)
        self.assertEqual(m.HIST_ID_MAX, 0x33)


class TestNativeWidthExactness(unittest.TestCase):

    def test_record_hist_uses_exact_u64_register_value(self):
        # 0x606ff06/0x606ff38 (0x606fef0) and 0x606ffe1/0x607002d (0x606ffd0)
        # carry the histogram sample in %rdx -> %rsi (uint64_t), never %xmm0.
        s = m.build_statistics()
        high_u64 = (1 << 60) + 1
        self.assertTrue(s.record_hist(2, high_u64))
        self.assertEqual(s.hists[2], [high_u64])
        self.assertTrue(s.record_hist(2, (1 << 64) + 7))
        self.assertEqual(s.hists[2][-1], 7)
        with self.assertRaises(ValueError):
            s.record_hist(2, 1.5)

    def test_bool_float_spellings_refuse(self):
        s = m.build_statistics()
        for make in (lambda: m.level_name(True),
                     lambda: m.record_tick_allowed(True, 0),
                     lambda: m.record_tick_allowed(1, 1.0),
                     lambda: m.timed_lock_allowed(True, True, 5, True),
                     lambda: s.set_stats_level(True),
                     lambda: s.record_tick(10, True),
                     lambda: s.record_hist(2, True),
                     lambda: m.split_microseconds(True),
                     lambda: m.FakeClock().advance(1.0)):
            with self.assertRaises(ValueError):
                make()
        self.assertEqual(s.level, m.LEVEL_DEFAULT)
        self.assertEqual(s.ticks, {})
        self.assertEqual(s.hists, {})

    def test_wait_unread_on_plain_arm_and_level_byte_store(self):
        # No stats/clock: the wait is never recorded, so a bool
        # spelling is not read and the plain path is taken.
        self.assertEqual(m.InstrumentedMutex().lock(True), ("plain", 0))
        self.assertEqual(m.InstrumentedCondVar().wait(True), ("plain", 0))
        s = m.build_statistics()
        s.set_stats_level(0x100 | m.LEVEL_DEFAULT)
        self.assertEqual(s.level, m.LEVEL_DEFAULT)
        # An exact int histogram value stores as the double.
        s.set_stats_level(m.K_ALL)
        self.assertTrue(s.record_hist(2, 3))
        self.assertEqual(s.hists[2], [3.0])

    def test_timed_lock_presence_exact_bools(self):
        for bad in ("false", 1, 0, None, []):
            with self.assertRaises(ValueError):
                m.timed_lock_allowed(bad, True, 5, 52)
            with self.assertRaises(ValueError):
                m.timed_lock_allowed(True, bad, 5, 52)
        # Absent stats/clock: level and code stay unread.
        self.assertFalse(m.timed_lock_allowed(False, True, "x", True))
        self.assertFalse(m.timed_lock_allowed(True, False, "x", True))
        self.assertTrue(m.timed_lock_allowed(True, True, 5, 52))


    def test_get_stats_level_reads_low_byte(self):
        s = m.build_statistics()
        s.level = 0x100 | m.K_ALL
        self.assertEqual(s.get_stats_level(), m.K_ALL)
        s.level = -1
        self.assertEqual(s.get_stats_level(), 0xFF)
        s.level = True
        with self.assertRaises(ValueError):
            s.get_stats_level()


    def test_zero_pointer_qwords_treated_as_null(self):
        # 0x606fbf9 / 0x606ff5f / 0x6070054: delegate qword tested against 0.
        for null_ptr in (0, 1 << 64):
            s = m.build_statistics(delegate=null_ptr)
            s.set_stats_level(m.K_ALL)
            self.assertTrue(s.record_tick(1, 5))
            self.assertEqual(s.ticks[1], 5)
            self.assertTrue(s.record_hist(1, 42))
            self.assertEqual(s.hists[1], [42])
        # 0x606ca6d / 0x606ca76 (mutex) and 0x606ccdd / 0x606cce6 / 0x606cf4f / 0x606cf58 (condvar):
        # zero 64-bit stats_ or clock_ pointers skip the timed path without reading stats.level.
        s = m.build_statistics()
        s.set_stats_level(m.K_ALL)
        clk = m.FakeClock()
        clk.now = 100
        for null_ptr in (0, 1 << 64):
            mu1 = m.InstrumentedMutex(stats=null_ptr, clock=clk, code=m.DB_MUTEX_WAIT_MICROS)
            self.assertEqual(mu1.lock(25), ("plain", 0))
            mu2 = m.InstrumentedMutex(stats=s, clock=null_ptr, code=m.DB_MUTEX_WAIT_MICROS)
            self.assertEqual(mu2.lock(25), ("plain", 0))
            cv1 = m.InstrumentedCondVar(stats=null_ptr, clock=clk, code=m.DB_MUTEX_WAIT_MICROS)
            self.assertEqual(cv1.wait(25), ("plain", 0))
            cv2 = m.InstrumentedCondVar(stats=s, clock=null_ptr, code=m.DB_MUTEX_WAIT_MICROS)
            self.assertEqual(cv2.wait(25), ("plain", 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
