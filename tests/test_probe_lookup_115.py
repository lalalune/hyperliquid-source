"""Tests for tools/probe_lookup_115.py (node #115 RE-014 lookup).

pytest-style with a plain-python __main__ runner, because pytest is
not installed on this VM; run: python3 tests/test_probe_lookup_115.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import probe_lookup_115 as m


def check(name, cond):
    if not cond:
        raise AssertionError(name)
    print("ok:", name)


def test_hash_empty_is_seed():
    check("hash empty returns seed",
          m.hash115(b"", m.SEED) == m.SEED)


def test_hash_single_word_independent():
    # Independent transcription of the one-word path: initial
    # len*mult ^ seed, add the word, multiply, xor-shift 16.
    data = b"\x01\x02\x03\x04"
    word = 0x04030201
    eax = ((4 * m.HASH_MULT) & m.MASK32) ^ m.SEED
    eax = (eax + word) & m.MASK32
    eax = (eax * m.HASH_MULT) & m.MASK32
    eax ^= eax >> 16
    check("hash single word matches independent transcription",
          m.hash115(data, m.SEED) == eax)


def test_hash_tail_independent():
    # Independent transcription of a 6-byte input (one word + 2 tail).
    data = b"\xaa\xbb\xcc\xdd\x11\x22"
    word = 0xDDCCBBAA
    eax = ((6 * m.HASH_MULT) & m.MASK32) ^ m.SEED
    eax = (eax + word) & m.MASK32
    eax = (eax * m.HASH_MULT) & m.MASK32
    eax ^= eax >> 16
    eax = (eax + (0x22 << 8)) & m.MASK32
    edx = (eax + 0x11) & m.MASK32
    edx = (edx * m.HASH_MULT) & m.MASK32
    eax = edx ^ (edx >> 24)
    check("hash word+tail matches independent transcription",
          m.hash115(data, m.SEED) == eax)


def test_hash_sensitivity():
    base = m.hash115(b"hello world", m.SEED)
    check("hash differs by seed",
          m.hash115(b"hello world", m.SEED ^ 1) != base)
    check("hash differs by input",
          m.hash115(b"hello worle", m.SEED) != base)
    check("hash differs by length",
          m.hash115(b"hello world!", m.SEED) != base)


def test_probe_round_zero_always():
    # rounds=0 still tests round 0: a word missing the mask bits
    # must miss, a word containing them must hit.
    words = [0]
    hit = m.probe_check(words, 1, 0, 0x12345678)
    prod = (0x12345678 * m.MASK_CONST) & m.MASK64
    mask = (1 << (prod & 63)) | (1 << ((prod >> 6) & 63))
    check("round 0 tested when rounds is 0 (miss)",
          hit == ((mask & ~0 & m.MASK64) == 0))
    words = [m.MASK64]
    check("round 0 tested when rounds is 0 (hit)",
          m.probe_check(words, 1, 0, 0x12345678) is True)


def test_probe_rotation_and_corruption():
    # Two rounds: word0 passes round 0, word1 must pass the
    # ror-12 mask of round 1; corrupting word1 flips hit to miss.
    h = 0x0BADF00D
    prod = (h * m.MASK_CONST) & m.MASK64
    mask0 = (1 << (prod & 63)) | (1 << ((prod >> 6) & 63))
    prod1 = m.ror64(prod, 12)
    mask1 = (1 << (prod1 & 63)) | (1 << ((prod1 >> 6) & 63))
    base = (2 * h) >> 32
    words = [0] * 4
    words[base ^ 0] = mask0
    words[base ^ 1] = mask1
    check("two-round hit", m.probe_check(words, 2, 2, h) is True)
    words[base ^ 1] &= ~mask1
    check("corruption flips hit to miss",
          m.probe_check(words, 2, 2, h) is False)


def test_gate():
    res = m.scan(False, None, 0, 16, 0, [0], None, [], 0, 0, None,
                 None, True, 0, False, None,
                 lambda p, n, s: 0, lambda: (1, 0), 0)
    check("gate returns 0 with no events",
          res.return_value == 0 and res.events == ["early_gate"])


def test_thunk_guard():
    check("thunk guard both zero",
          m.thunk_guard(0, 0) is True)
    check("thunk guard options nonzero",
          m.thunk_guard(1, 0) is False)
    check("thunk guard host nonzero",
          m.thunk_guard(0, 1) is False)


def test_miss_literal_and_status():
    res = m.scan(True, None, 0, 16, 0, [0], None, [], 0, 0, None,
                 {"words": [0], "count": 1, "rounds": 0}, 1, 6,
                 False, None, lambda p, n, s: 0x12345678,
                 lambda: (1, 0), 0)
    check("miss stores literal qword",
          res.out_sentinel == 0x00FFFFFFFFFFFFFF)
    check("miss installs status 6",
          res.status == (b"\x06\x00\x00\x00\x00\x00", None))
    check("miss increments +0x208",
          res.counters["plus_0x208"] == 1)


def test_miss_status_skip_byte2():
    # The byte-2 skip is reachable on the driver path, where the
    # driver sets the -0x81 out byte: driver returns (0, 1) with
    # r9 first byte 2, so install_status is called and skips.
    res = m.scan(True, None, 0, 16, 0, [0], None, [], 0, 0, None,
                 None, True, 2,
                 False, None, lambda p, n, s: 0x12345678,
                 lambda: (0, 1), 0)
    check("status skipped when r9 first byte is 2",
          res.status is None and "status_skip_byte2" in res.events)


def test_driver_and_epilogue():
    res = m.scan(True, {"member": 1}, 0, 16, 0, [5], ["old"],
                 ["p0", "p1", "pair"], 100, 116, 9,
                 {"words": [m.MASK64], "count": 1, "rounds": 0}, 1,
                 0, False, None, lambda p, n, s: 0x12345678,
                 lambda: (7, 0), 1)
    check("driver path returns out82",
          res.return_value == 7)
    check("max updated and string replaced",
          res.out_max[0] == 9 and res.out_string[0] == "pair")
    check("epilogue releases member and destroys timer",
          "member_released" in res.events
          and "timer_destroyed" in res.events)
    check("hit increments +0x200 and epilogue +0x120",
          res.counters["plus_0x200"] == 1
          and res.counters["plus_0x120"] == 1)


def test_no_probe_table_calls_driver():
    res = m.scan(True, None, 0, 16, 0, [0], None, [], 0, 0, None,
                 None, True, 0, False, None,
                 lambda p, n, s: 0, lambda: (3, 1), 0)
    check("null probe table calls driver",
          res.return_value == 3 and "driver_called" in res.events)


def test_pair_index():
    check("pair index arithmetic",
          m.pair_index(116, 100) == 2)


def test_probe_length():
    check("probe length formula",
          m.probe_length(100, 200, 40) == 52)


def test_move_record():
    dst = [b"\x01\x02\x03\x04\x05\x06", 0x01D0]
    src = [b"\x06\x00\x00\x00\x00\x00", None]
    old = m.move_record(dst, src)
    check("move installs record and zeroes source",
          dst == [b"\x06\x00\x00\x00\x00\x00", None]
          and src == [b"\x00" * 6, None] and old == 0x01D0)



def test_thunk_guard_reads_bytes():
    check("thunk guard 0x100 reads as byte 0",
          m.thunk_guard(0x100, -0x100) is True)
    check("thunk guard 0x101 reads as byte 1",
          m.thunk_guard(0x101, 0) is False
          and m.thunk_guard(0, 0x101) is False)


def test_miss_status_r9_byte_width():
    res = m.scan(True, None, 0, 16, 0, [0], None, [], 0, 0, None,
                 {"words": [0], "count": 1, "rounds": 0}, 1, 0x106,
                 False, None, lambda p, n, s: 0x12345678,
                 lambda: (1, 0), 0)
    check("miss with r9 byte 6 (0x106) installs status 6",
          res.status == (b"\x06\x00\x00\x00\x00\x00", None))


def test_status_skip_r9_byte_width():
    res = m.scan(True, None, 0, 16, 0, [0], None, [], 0, 0, None,
                 None, True, 0x102,
                 False, None, lambda p, n, s: 0x12345678,
                 lambda: (0, 1), 0)
    check("status skipped when r9 byte is 2 (0x102)",
          res.status is None and "status_skip_byte2" in res.events)


def test_raw_mode_byte_width():
    # host +0x30 byte 0 (0x100) takes the virtual variant: a false
    # predicate calls the driver instead of hashing directly.
    res = m.scan(True, None, 0, 16, 0, [0], None, [], 0, 0, None,
                 {"words": [0], "count": 1, "rounds": 0}, 0x100, 0,
                 False, None, lambda p, n, s: 0x12345678,
                 lambda: (5, 0), 0)
    check("raw-mode byte 0 (0x100) takes virtual variant to driver",
          res.return_value == 5 and "driver_called" in res.events
          and res.out_sentinel is None)

def test_native_width_exactness():
    for make in (lambda: m.ror64(True, 12),
                 lambda: m.hash115("hello", m.SEED),
                 lambda: m.hash115(b"hello", True),
                 lambda: m.probe_check([0], True, 0, 1),
                 lambda: m.probe_check([True], 1, 0, 1),
                 lambda: m.probe_length(True, 200, 40),
                 lambda: m.pair_index(116.0, 100),
                 lambda: m.thunk_guard(True, 0),
                 lambda: m.install_status(m.LookupResult(), True)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("accepted bool/float/str spelling")
    dst = [b"oldhdr", 0x1111]
    src = [b"12345", 0x2222]
    try:
        m.move_record(dst, src)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted short header")
    check("refused move changes nothing",
          dst == [b"oldhdr", 0x1111] and src == [b"12345", 0x2222])
    # Bool r9 refuses before the transform arm mutates outputs.
    out_max, out_string = [5], ["old"]
    try:
        m.scan(True, {"member": 1}, 0, 16, 0, out_max, out_string,
               ["p0", "p1", "pair"], 100, 116, 9, None, True, True,
               False, None, lambda p, n, s: 0, lambda: (1, 0), 0)
    except ValueError:
        pass
    else:
        raise AssertionError("bool r9 accepted")
    check("bool r9 leaves outputs untouched",
          out_max == [5] and out_string == ["old"])
    # Old pointer exact-read; bytearray header type preserved.
    dst = [bytearray(b"oldhdr"), (1 << 64) | 0x1111]
    src = [b"\x06\x00\x00\x00\x00\x00", 0x2222]
    check("wide old pointer wraps", m.move_record(dst, src) == 0x1111)
    check("header type preserved",
          type(dst[0]) is bytearray and bytes(dst[0]) == src[0][:0] + b"\x06\x00\x00\x00\x00\x00")
    dst = [b"oldhdr", True]
    src = [b"\x06\x00\x00\x00\x00\x00", 0x2222]
    try:
        m.move_record(dst, src)
    except ValueError:
        pass
    else:
        raise AssertionError("bool old pointer accepted")
    check("bool old pointer refusal changes nothing",
          dst == [b"oldhdr", True] and src[1] == 0x2222)


def test_hash_tail_bytes_sign_extended():
    # 0x61c34a0 folds tail bytes in with movsbl (see the dedicated
    # model tools/hash_entry_61c34a0_115.py): a tail byte >= 0x80
    # contributes its signed value, not its unsigned byte value.
    # Anchors are that model's outputs for the same inputs/seeds.
    check("hash 0xff tail sign-extended",
          m.hash115(b"\xff", 397) == 0x517C4DF6)
    check("hash 0x80 tail sign-extended",
          m.hash115(b"\x80", m.SEED) == 0x91B755F4)
    check("hash second tail byte sign-extended",
          m.hash115(b"a\x80", m.SEED) == 0xDDBCDDD4)
    check("hash third tail byte sign-extended",
          m.hash115(b"ab\xff", m.SEED) == 0x0FF101A5)
    check("hash tail after a word sign-extended",
          m.hash115(b"abcd\x80", 397) == 0xB938D55A)


def test_null_qword_member_and_table():
    # A plain 0 / 2**64 member is the null member (key handling
    # skipped, no epilogue release) and a plain 0 / 2**64 probe
    # table is the null table at host +0xc60 (driver called).
    for null in (0, 1 << 64):
        res = m.scan(True, null, 0, 16, 0, [5], ["old"],
                     ["p0", "p1", "pair"], 100, 116, 9,
                     null, True, 0, False, None,
                     lambda p, n, s: 0, lambda: (3, 1), 0)
        check("null-qword member/table take the null arms",
              res.return_value == 3
              and "driver_called" in res.events
              and "member_released" not in res.events
              and res.out_max[0] == 5
              and res.out_string[0] == "old")



def test_exact_probe_containers_and_callee_results():
    # Probe words are an exact list/tuple of qwords: a dict
    # aliases slots by key, and a round index past the words
    # refuses instead of crashing with a raw IndexError.
    try:
        m.probe_check({0: m.MASK64}, 1, 0, 0x12345678)
    except ValueError:
        pass
    else:
        raise AssertionError("dict probe words accepted")
    check("tuple probe words scan",
          m.probe_check((m.MASK64,), 1, 0, 0x12345678) is True)
    try:
        m.probe_check([m.MASK64], 1, 2, 0x12345678)
    except ValueError:
        pass
    else:
        raise AssertionError("short probe words accepted")

    def scan_kw(**overrides):
        kw = dict(host_c18=True, member=None, range_start=0,
                  range_end=16, holder_adj=0, out_max=[0],
                  out_string=None, pairs=[], table18_base=0,
                  member90_ptr=0, transform_result=None,
                  probe_table={"words": [0], "count": 1, "rounds": 0},
                  raw_mode=1, r9_first_byte=6, predicate_result=False,
                  transform_pair=None,
                  hash_fn=lambda p, n, s: 0x12345678,
                  driver=lambda: (1, 0), timer_start=0)
        kw.update(overrides)
        return m.scan(**kw)

    # The probe table is an exact dict with its three fields.
    for bad_table in (5, {"count": 1}):
        try:
            scan_kw(probe_table=bad_table)
        except ValueError:
            pass
        else:
            raise AssertionError("bad probe table accepted")

    class LyingTable(dict):
        def __getitem__(self, k):
            return self._spell[k]

        def __contains__(self, k):
            return k in self._spell

    lying = LyingTable()
    lying._spell = {"words": [m.MASK64], "count": 1, "rounds": 0}
    try:
        scan_kw(probe_table=lying)
    except ValueError:
        pass
    else:
        raise AssertionError("lying probe table accepted")

    # The virtual arm reads a predicate byte and an exact
    # (pointer, length) transform pair; the hash/driver
    # callees must be callable where consulted.
    try:
        scan_kw(raw_mode=0, predicate_result="false")
    except ValueError:
        pass
    else:
        raise AssertionError("string predicate accepted")
    for bad_pair in ({0: 10, 1: 20}, [10, 20]):
        try:
            scan_kw(raw_mode=0, predicate_result=True,
                    transform_pair=bad_pair)
        except ValueError:
            pass
        else:
            raise AssertionError("bad transform pair accepted")
    check("tuple transform pair hashes",
          "probe_miss" in scan_kw(raw_mode=0, predicate_result=True,
                                  transform_pair=(10, 20)).events)
    try:
        scan_kw(hash_fn="hash")
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable hash accepted")

    # The driver writes two out bytes: an exact tuple of
    # exact bytes (256 reads as byte 0).
    for bad_driver in (lambda: [7, 0], lambda: {7: 0, 0: 1},
                       lambda: (True, 0), "driver"):
        try:
            scan_kw(probe_table=None, driver=bad_driver)
        except ValueError:
            pass
        else:
            raise AssertionError("bad driver accepted")
    check("wide driver byte wraps",
          scan_kw(probe_table=None,
                  driver=lambda: (256, 0)).return_value == 0)

    # The timer start is a qword value: 2**64 wraps to the
    # zero start that destroys nothing, a string refuses.
    check("wrapped timer start destroys nothing",
          "timer_destroyed" not in scan_kw(timer_start=1 << 64).events)
    try:
        scan_kw(timer_start="x")
    except ValueError:
        pass
    else:
        raise AssertionError("string timer start accepted")


def test_transform_arm_validates_before_storing():
    # A refused string replacement must not leave the max
    # stored: pairs/out-string shapes and the pair index are
    # validated before either output changes, and the
    # transform result itself is an exact qword.
    def member_scan(out_max, out_string, pairs, result=9):
        return m.scan(True, {"member": 1}, 0, 16, 0, out_max,
                      out_string, pairs, 100, 116, result, None,
                      True, 0, False, None, lambda p, n, s: 0,
                      lambda: (1, 0), 0)

    out_max, out_string = [5], ("old",)
    try:
        member_scan(out_max, out_string, ["p0", "p1", "pair"])
    except ValueError:
        pass
    else:
        raise AssertionError("tuple out string accepted")
    check("refused replacement leaves max untouched", out_max == [5])

    out_max, out_string = [5], ["old"]
    try:
        member_scan(out_max, out_string, ["only"])
    except ValueError:
        pass
    else:
        raise AssertionError("out-of-range pair accepted")
    check("out-of-range pair leaves outputs untouched",
          out_max == [5] and out_string == ["old"])

    out_max, out_string = [5], ["old"]
    try:
        member_scan(out_max, out_string, {2: "pair"})
    except ValueError:
        pass
    else:
        raise AssertionError("dict pairs accepted")
    check("dict pairs leave outputs untouched",
          out_max == [5] and out_string == ["old"])

    out_max, out_string = [5], ["old"]
    try:
        member_scan(out_max, out_string, ["p0", "p1", "pair"], result=9.5)
    except ValueError:
        pass
    else:
        raise AssertionError("float transform result accepted")
    check("float transform leaves outputs untouched",
          out_max == [5] and out_string == ["old"])

    # Exact shapes still update and replace as before.
    out_max, out_string = [5], ["old"]
    res = member_scan(out_max, out_string, ["p0", "p1", "pair"])
    check("exact transform arm updates",
          out_max == [9] and out_string == ["pair"]
          and "string_replaced" in res.events)


def test_move_record_exact_record_lists():
    # Records are [header, pointer] lists: tuple/dict records
    # refuse before either record changes.
    dst = (b"oldhdr", 0x1111)
    src = [b"\x06\x00\x00\x00\x00\x00", None]
    try:
        m.move_record(dst, src)
    except ValueError:
        pass
    else:
        raise AssertionError("tuple record accepted")
    check("refused move leaves source untouched",
          src == [b"\x06\x00\x00\x00\x00\x00", None])
    dst = [b"oldhdr", 0x1111]
    try:
        m.move_record(dst, {0: b"\x06\x00\x00\x00\x00\x00", 1: None})
    except ValueError:
        pass
    else:
        raise AssertionError("dict record accepted")
    check("refused move leaves destination untouched",
          dst == [b"oldhdr", 0x1111])


def test_host_gate_is_null_pointer_and_range_unread_off_probe():
    # host +0xc18 is a pointer slot: a falsy opaque token does
    # not take the early gate, and the range fields are read
    # only where the probe hashes, so a malformed range cannot
    # refuse the null-table driver arm.
    res = m.scan("", None, 0, 16, 0, [0], None, [], 0, 0, None,
               None, 0, 0, True, None, lambda *a: 0,
               lambda: (1, 0), 0)
    assert "early_gate" not in res.events, res.events
    res = m.scan(0, None, "x", 16, 0, [0], None, [], 0, 0, None,
               None, 0, 0, True, None, lambda *a: 0,
               lambda: (1, 0), 0)
    assert res.events == ["early_gate"], res.events
    res = m.scan(1, None, "x", "y", "z", [0], None, [], 0, 0, None,
               None, 0, 0, True, None, lambda *a: 0,
               lambda: (1, 0), 0)
    assert "driver_called" in res.events, res.events

def test_bytes_like_refuses_strided_and_non_exact_spellings():
    # A strided view gathers bytes that exist nowhere contiguous
    # in the buffer; hashing them names input the native
    # pointer/length pair never had.
    for bad in (memoryview(b"AxBxCxDx")[::2],
                memoryview(b"ABCD").cast("B", (2, 2))):
        try:
            m.hash115(bad, 0)
        except ValueError:
            continue
        raise AssertionError("strided spelling accepted")
    # A bare array is a buffer-protocol spelling, not an exact
    # bytes buffer, and refuses the same way.
    from array import array
    try:
        m.hash115(array("B", b"ABCD"), 0)
    except ValueError:
        pass
    else:
        raise AssertionError("array spelling accepted")
    # Wide-format contiguous views keep the underlying-bytes pin.
    check("wide-format view hashes underlying bytes",
          m.hash115(memoryview(array("H", [0x4241])), 0)
          == m.hash115(b"AB", 0))
    check("bytearray hashes like bytes",
          m.hash115(bytearray(b"ABCD"), 0) == m.hash115(b"ABCD", 0))


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]



import unittest as _unittest_2145
def _pinned_constants_refused_2145():
    # HASH_MULT rebound to 1 hashed b'a' to 98 instead of the golden
    # vector; MASK_CONST deleted was never read by the hash arm.
    import probe_lookup_115 as mod
    names = ('SEED', 'MASK_CONST', 'HASH_MULT', 'MASK64', 'MASK32',
             'MISS_LITERAL',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.hash115(b'a', 0)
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
        mod.HASH_MULT = 1
        try:
            refused()
        finally:
            mod.HASH_MULT = saved['HASH_MULT']
        del mod.MASK_CONST
        try:
            refused()
        finally:
            mod.MASK_CONST = saved['MASK_CONST']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.hash115(b'a', 0) == 0xCA6C9DD6
    assert mod.ror64(1, 1) == 1 << 63
    assert mod.probe_check([(1 << 64) - 1], 1, 1, 0) is True



class PinnedConstantsRefused2145(_unittest_2145.TestCase):
    def test_pinned_constants_refused_2145(self):
        _pinned_constants_refused_2145()

if __name__ == "__main__":
    for t in TESTS:
        t()
    print("ALL %d TESTS PASSED" % len(TESTS))
