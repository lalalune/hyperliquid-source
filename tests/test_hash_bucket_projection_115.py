"""Tests for the node #115 hash-bucket projection model (0x5f099b0).

Run under plain python3 (pytest is not installed on this VM):

    python3 tests/test_hash_bucket_projection_115.py
"""

import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import hash_bucket_projection_115 as m

MASK64 = (1 << 64) - 1


def test_magic_is_inverse_of_seven():
    assert (m.MAGIC * 7) & MASK64 == 1
    assert m.ENTRY_BYTES == 56
    assert m.QWORDS_PER_ENTRY == 7


def test_scaled_count_is_entry_count_for_whole_spans():
    for entries in (0, 1, 2, 3, 10, 1000, 1 << 20):
        assert m.scaled_count(56 * entries) == entries


def test_scaled_count_literal_for_nonwhole_span():
    # No divisibility guard in-window: one extra qword past a whole
    # span scales literally, it does not round down to the entry
    # count. Callers must pass whole-entry spans.
    assert m.scaled_count(64) == (m.MAGIC + 1) & MASK64
    assert m.scaled_count(56 * 5 + 8) != 5


def test_empty_table_projects_to_base():
    assert m.bucket_index(0xDEADBEEF, 0) == 0
    assert m.entry_address(0x100000, 0xDEADBEEF, 0) == 0x100000


def test_bucket_bounds_and_edges():
    for entries in (1, 2, 7, 1000):
        span = 56 * entries
        assert m.bucket_index(0, span) == 0
        assert m.bucket_index(MASK64, span) == entries - 1
        for h in (1, 12345, 1 << 63, MASK64 - 1):
            assert 0 <= m.bucket_index(h, span) < entries


def test_entry_address_stride():
    base = 0x500000
    for entries in (10, 1000):
        span = 56 * entries
        seen = set()
        for h in range(0, 1 << 64, (1 << 64) // 97):
            addr = m.entry_address(base, h, span)
            assert (addr - base) % 56 == 0
            assert base <= addr < base + 56 * entries
            seen.add(addr)
        assert len(seen) > 1


def test_limb_transcription_matches_closed_form():
    rng = random.Random(115099)
    pairs = [(0, 0), (MASK64, MASK64), (1, 1), (MASK64, 1), (1, MASK64)]
    pairs += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(200)]
    for h, scaled in pairs:
        assert m.limb_high_product(h, scaled) == ((h * scaled) & ((1 << 128) - 1)) >> 64


def test_project_end_to_end_with_stub_hash():
    def stub_hash(key):
        # A fixed stand-in for callee 0x61c38a0: not the real hash,
        # only a deterministic input to the projection.
        total = 0
        for byte in key:
            total = (total * 31 + byte) & MASK64
        return total

    base, entries = 0x800000, 1000
    span = 56 * entries
    addr = m.project(base, base + span, b"hello", stub_hash)
    h = stub_hash(b"hello")
    assert addr == base + 56 * (((h * entries) & ((1 << 128) - 1)) >> 64)
    # Same key, same table -> same entry; different key may differ.
    assert m.project(base, base + span, b"hello", stub_hash) == addr
    assert base <= addr < base + span


def test_project_uses_host_span_not_assumed_count():
    # Doubling the span doubles the entry count the projection
    # divides over: the window reads the span, never a count field.
    def const_hash(_key):
        return MASK64

    base = 0x1000
    assert m.project(base, base + 5600, b"k", const_hash) == base + 56 * 99
    assert m.project(base, base + 11200, b"k", const_hash) == base + 56 * 199


def test_packet_records_match_model():
    root = os.path.join(os.path.dirname(__file__), "..")
    path = os.path.join(
        root, "research/work-items/RE-001-hash-bucket-projection-115",
        "records.json")
    records = json.load(open(path))
    assert records["window"]["start"] == "0x5f099b0"
    assert records["window"]["end"] == "0x5f09a42"
    assert records["window"]["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["scale"]["magic"] == hex(m.MAGIC)
    assert records["scale"]["entry_bytes"] == m.ENTRY_BYTES
    assert records["hash_call"]["target"] == "0x61c38a0"
    assert records["census"]["direct_calls"] == [
        "0x5f0c460", "0x5f0c712", "0x5f0c74c", "0x5f0cad8",
        "0x5f0cb12", "0x5f0f6bd", "0x5f0fbdf"]



def test_native_width_exactness():
    # Span/hash/base are qwords: bool must not alias 1 and a wide
    # base spelling wraps in the returned entry address.
    assert m.entry_address((1 << 64) + 0x1000, 0, 56) == 0x1000
    # The key slice is exact bytes: a list of byte values hashes
    # through a stub exactly like the bytes spelling, so it must
    # refuse before the hash callee runs.
    calls = []

    def recording_hash(key):
        calls.append(key)
        return 0
    for bad_key in ([104, 101], bytearray(b"k"), "k"):
        try:
            m.project(0x1000, 0x1000 + 56, bad_key, recording_hash)
        except ValueError:
            pass
        else:
            raise AssertionError("non-bytes key not refused")
    assert calls == []
    for fn in (lambda: m.scaled_count(True),
               lambda: m.bucket_index(True, 56),
               lambda: m.entry_address(True, 0, 56),
               lambda: m.project(0x1000, True, b"k", lambda k: 0),
               lambda: m.project(0x1000, 0x1000 + 56, b"k",
                                 lambda k: True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool qword field not refused")



def test_hash_callee_must_be_callable():
    # The hash callee runs on every projection: a non-callable
    # refuses with ValueError at the call point instead of
    # crashing raw with TypeError after the key/span reads.
    for bad in (None, 42, "hash", b"hash"):
        try:
            m.project(0x1000, 0x1000 + 56, b"k", bad)
        except ValueError:
            pass
        else:
            raise AssertionError("non-callable hash callee accepted")
    assert m.project(0x1000, 0x1000 + 56, b"k", lambda k: 0) == 0x1000



def test_projection_refuses_nonwhole_spans():
    # A span that is not a whole number of 56-byte entries is not
    # a table the window can project into: before, a 55-byte span
    # bucketed near 2**64/7 and a 3-entries-plus-8 span bucketed
    # near 2**64, both far past the table.
    for span in (1, 55, 57, 100, 56 * 3 + 8, 56 * 5 + 8):
        for fn in (lambda s=span: m.bucket_index(MASK64, s),
                   lambda s=span: m.entry_address(0x1000, MASK64, s)):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError("non-whole span %r accepted" % span)


def test_projection_refuses_negative_and_wide_spans():
    # The span is a signed-64 difference of two host fields: a
    # negative span (end before base) bucketed near 2**64, and a
    # span past 2**64 aliased its low qword (2**64 + 56 read as
    # a one-entry table).
    for span in (-56, -1, 1 << 63, (1 << 64) + 56, (1 << 64) + 55):
        try:
            m.bucket_index(MASK64, span)
        except ValueError:
            pass
        else:
            raise AssertionError("out-of-domain span %r accepted" % span)


def test_project_refuses_unspellable_span_before_hash():
    # project refuses an end-before-base or non-whole span before
    # the hash callee runs, as with the key shape.
    calls = []

    def recording_hash(key):
        calls.append(key)
        return MASK64

    for base, end in ((0x2000, 0x1000), (0x1000, 0x1000 + 100),
                      (0x1000, 0x1000 + 55)):
        try:
            m.project(base, end, b"k", recording_hash)
        except ValueError:
            pass
        else:
            raise AssertionError("unspellable span accepted")
    assert calls == []
    assert m.project(0x1000, 0x1000 + 56, b"k", recording_hash) == 0x1000


def test_projection_whole_spans_unchanged():
    # Whole-entry spans (and the empty table) project exactly as
    # before: bucket in [0, entries), address on an entry stride.
    assert m.bucket_index(MASK64, 0) == 0
    assert m.entry_address(0x1000, MASK64, 0) == 0x1000
    for entries in (1, 2, 3, 7, 1000):
        span = 56 * entries
        assert m.bucket_index(0, span) == 0
        assert m.bucket_index(MASK64, span) == entries - 1
        addr = m.entry_address(0x1000, MASK64, span)
        assert addr == 0x1000 + 56 * (entries - 1)
TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]


def main():
    failed = 0
    for test in TESTS:
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - report and continue
            failed += 1
            print("FAIL %s: %r" % (test.__name__, exc))
        else:
            print("ok %s" % test.__name__)
    print("%d passed, %d failed" % (len(TESTS) - failed, failed))
    return 1 if failed else 0




import unittest as _unittest_1415
def _pinned_constants_refused_1415():
    # MAGIC rebound moved the inverse-of-7 scale,
    # ENTRY_BYTES/QWORDS_PER_ENTRY rebound moved the entry geometry,
    # MASK64 rebound moved the qword width; any name deleted passed
    # unchecked.
    import hash_bucket_projection_115 as mod
    names = ('MASK64', 'MAGIC', 'ENTRY_BYTES', 'QWORDS_PER_ENTRY')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.scaled_count(56 * 3)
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
        mod.MAGIC = 0
        try:
            refused()
        finally:
            mod.MAGIC = saved['MAGIC']
        del mod.ENTRY_BYTES
        try:
            refused()
        finally:
            mod.ENTRY_BYTES = saved['ENTRY_BYTES']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.scaled_count(56 * 3) == 3
    assert (mod.MAGIC * 7) & mod.MASK64 == 1
    assert mod.bucket_index(0, 56 * 10) == 0
    assert mod.entry_address(0x1000, 0, 56 * 10) == 0x1000
    assert mod.project(0x1000, 0x1000 + 56 * 10, b'k',
                       lambda key: 0) == 0x1000


class PinnedConstantsRefused1415(_unittest_1415.TestCase):
    def test_pinned_constants_refused_1415(self):
        _pinned_constants_refused_1415()

if __name__ == "__main__":
    sys.exit(main())
