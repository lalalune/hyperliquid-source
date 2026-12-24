"""Tests for the node #115 footer magic model
(tools/footer_magic_115.py).

Runnable with pytest, or by invoking each test_* function directly.
"""

from tools.footer_magic_115 import (
    BLOCK_CURRENT,
    BLOCK_LEGACY,
    CUCKOO_CANDIDATE,
    PAIR2_CURRENT,
    PAIR2_WRITTEN,
    SUBSTITUTIONS,
    build_footer,
    decode_gate,
    encode_block_handle,
)


def test_encode_block_handle_varint_pair():
    assert encode_block_handle(0, 0) == b"\x00\x00"
    assert encode_block_handle(300, 47) == b"\xac\x02\x2f"
    assert encode_block_handle(0xFFFFFFFF, 1) == b"\xff\xff\xff\xff\x0f\x01"


def test_encode_block_handle_rejects_out_of_varint64_range():
    # A negative field would shift arithmetically forever (-1 >> 7
    # stays -1) and hang; a field above u64 encodes bits the varint64
    # decoder drops. Both must raise instead.
    for pair in ((-1, 0), (0, -5), (1 << 64, 0), (0, 1 << 64)):
        try:
            encode_block_handle(*pair)
        except ValueError:
            continue
        raise AssertionError("no ValueError for %r" % (pair,))


def test_build_legacy_form_layout_and_length():
    footer = build_footer(0, 0, BLOCK_CURRENT, (0x1000, 0x200), (0x3000, 0x40))
    assert len(footer) == 48
    handles = encode_block_handle(0x1000, 0x200) + encode_block_handle(0x3000, 0x40)
    assert footer[:len(handles)] == handles
    assert footer[len(handles):40] == bytes(40 - len(handles))


def test_build_legacy_substitutes_block_magic():
    footer = build_footer(0, 0, BLOCK_CURRENT, (0, 0), (0, 0))
    assert int.from_bytes(footer[40:48], "little") == BLOCK_LEGACY


def test_build_legacy_substitutes_pair2_magic():
    footer = build_footer(0, 0, PAIR2_CURRENT, (0, 0), (0, 0))
    assert int.from_bytes(footer[40:48], "little") == PAIR2_WRITTEN


def test_build_legacy_keeps_unknown_candidate():
    footer = build_footer(0, 0, 0x1122334455667788, (0, 0), (0, 0))
    assert int.from_bytes(footer[40:48], "little") == 0x1122334455667788


def test_build_versioned_form_layout():
    footer = build_footer(3, 2, BLOCK_CURRENT, (0x10, 0x20), (0x30, 0x40))
    assert len(footer) == 53
    assert footer[0] == 2
    handles = encode_block_handle(0x10, 0x20) + encode_block_handle(0x30, 0x40)
    assert footer[1:1 + len(handles)] == handles
    assert footer[1 + len(handles):41] == bytes(41 - 1 - len(handles))
    assert int.from_bytes(footer[41:45], "little") == 3
    # No substitution in the versioned form.
    assert int.from_bytes(footer[45:53], "little") == BLOCK_CURRENT


def test_build_versioned_keeps_cuckoo_candidate():
    footer = build_footer(1, 0, CUCKOO_CANDIDATE, (0, 0), (0, 0))
    assert int.from_bytes(footer[45:53], "little") == CUCKOO_CANDIDATE
    assert int.from_bytes(footer[41:45], "little") == 1


def test_gate_accepts_legacy_and_normalizes():
    assert decode_gate(BLOCK_LEGACY, 0) == (True, BLOCK_CURRENT, 5, "decode48")
    assert decode_gate(BLOCK_LEGACY, BLOCK_CURRENT) == (
        True, BLOCK_CURRENT, 5, "decode48")


def test_gate_rejects_legacy_for_other_expectations():
    assert decode_gate(BLOCK_LEGACY, PAIR2_CURRENT)[0] is False
    assert decode_gate(BLOCK_LEGACY, BLOCK_LEGACY)[0] is False


def test_gate_accepts_pair2_written_and_normalizes():
    assert decode_gate(PAIR2_WRITTEN, 0) == (True, PAIR2_CURRENT, 0, "decode48")
    assert decode_gate(PAIR2_WRITTEN, PAIR2_CURRENT) == (
        True, PAIR2_CURRENT, 0, "decode48")
    assert decode_gate(PAIR2_WRITTEN, BLOCK_CURRENT)[0] is False


def test_gate_stores_current_and_expected_values_unchanged():
    assert decode_gate(BLOCK_CURRENT, BLOCK_CURRENT) == (
        True, BLOCK_CURRENT, None, "decode_current")
    assert decode_gate(0x1122334455667788, 0x1122334455667788) == (
        True, 0x1122334455667788, 0, "decode48_versioned")


def test_gate_no_expectation_accepts_arbitrary_trailing():
    assert decode_gate(0xDEADBEEFCAFEF00D, 0) == (
        True, 0xDEADBEEFCAFEF00D, 0, "decode48_versioned")


def test_gate_rejects_mismatch_with_specific_expectation():
    assert decode_gate(0xDEADBEEFCAFEF00D, BLOCK_CURRENT) == (
        False, None, None, "error")
    assert decode_gate(PAIR2_CURRENT, PAIR2_CURRENT)[0] is True


def test_build_reads_version_checksum_and_magic_at_native_width():
    # Format version is the dword in edx: 2**32 is version 0, so the
    # 48-byte legacy form (with substitution) is written, not the
    # 53-byte form. The checksum type is the byte in r8b and the
    # candidate magic the qword in rsi, so bits above those widths
    # are dropped rather than raising or changing the footer.
    legacy = build_footer(1 << 32, 0, BLOCK_CURRENT, (0, 0), (0, 0))
    assert len(legacy) == 48
    assert int.from_bytes(legacy[40:48], "little") == BLOCK_LEGACY
    versioned = build_footer((1 << 32) + 3, 256 + 2,
                             BLOCK_CURRENT + (1 << 64), (0, 0), (0, 0))
    assert len(versioned) == 53
    assert versioned[0] == 2
    assert int.from_bytes(versioned[41:45], "little") == 3
    assert int.from_bytes(versioned[45:53], "little") == BLOCK_CURRENT


def test_gate_reads_trailing_and_expected_as_qwords():
    assert decode_gate(BLOCK_LEGACY + (1 << 64),
                       BLOCK_CURRENT + (1 << 64)) == (
        True, BLOCK_CURRENT, 5, "decode48")
    assert decode_gate(BLOCK_CURRENT + (1 << 64), 0) == (
        True, BLOCK_CURRENT, None, "decode_current")


def test_native_width_exactness():
    # Bool is an int subclass, so True/False would otherwise read as
    # 1/0, and a float fails later with a TypeError from the bit ops.
    # Both must be rejected up front with ValueError, like the
    # out-of-range guard in encode_block_handle. Out-of-range ints
    # still wrap at native width (pinned by the tests above).
    for pair in ((True, 0), (0, False), (1.0, 0), (0, 2.5)):
        try:
            encode_block_handle(*pair)
        except ValueError:
            continue
        raise AssertionError("no ValueError for %r" % (pair,))
    for args in ((True, False, BLOCK_CURRENT, (0, 0), (0, 0)),
                 (0, True, BLOCK_CURRENT, (0, 0), (0, 0)),
                 (0, 0, True, (0, 0), (0, 0))):
        try:
            build_footer(*args)
        except ValueError:
            continue
        raise AssertionError("no ValueError for %r" % (args,))
    for pair in ((True, False), (0, True), ([], 0), (0, [])):
        try:
            decode_gate(*pair)
        except ValueError:
            continue
        raise AssertionError("no ValueError for %r" % (pair,))


def test_build_footer_accepts_iterable_pairs_without_changing_encoding():
    from collections import namedtuple

    Pair = namedtuple("Pair", "offset size")
    pair_factories = (
        lambda: b"\x10\x20",
        lambda: bytearray([16, 32]),
        lambda: {16: "ignored", 32: "ignored"},
        lambda: Pair(16, 32),
        lambda: (value for value in (16, 32)),
    )
    for version, checksum in ((0, 0), (3, 2)):
        expected = build_footer(version, checksum, BLOCK_CURRENT,
                                (16, 32), (48, 64))
        expected_index = build_footer(version, checksum, BLOCK_CURRENT,
                                      (48, 64), (16, 32))
        # Exact list and tuple pairs retain their previous encoding.
        assert build_footer(version, checksum, BLOCK_CURRENT,
                            [16, 32], [48, 64]) == expected
        for factory in pair_factories:
            assert build_footer(version, checksum, BLOCK_CURRENT,
                                factory(), (48, 64)) == expected
            assert build_footer(version, checksum, BLOCK_CURRENT,
                                (48, 64), factory()) == expected_index


def test_build_footer_rejects_bad_pair_arity_and_fields():
    bad_arity_factories = (
        lambda: None,
        lambda: 5,
        lambda: (),
        lambda: (0,),
        lambda: (0, 0, 0),
        lambda: b"\x10",
        lambda: b"\x10\x20\x30",
        lambda: {16: "x"},
        lambda: {16: "x", 32: "y", 48: "z"},
        lambda: (value for value in (0,)),
        lambda: (value for value in (0, 0, 0)),
    )
    for factory in bad_arity_factories:
        for args in ((0, 0, BLOCK_CURRENT, factory(), (0, 0)),
                     (0, 0, BLOCK_CURRENT, (0, 0), factory()),
                     (3, 2, BLOCK_CURRENT, factory(), (0, 0))):
            try:
                build_footer(*args)
            except ValueError:
                continue
            raise AssertionError("no ValueError for %r" % (args,))

    # Correct arity does not bypass exact-integer field validation.
    for args in ((0, 0, BLOCK_CURRENT, "ab", (0, 0)),
                 (0, 0, BLOCK_CURRENT, (0, 0), "ab"),
                 (3, 2, BLOCK_CURRENT, "ab", (0, 0))):
        try:
            build_footer(*args)
        except ValueError:
            continue
        raise AssertionError("no ValueError for %r" % (args,))


def test_substitution_table_read_only_0845():
    # The pinned legacy substitutions cannot be rewritten by a
    # caller between builds: mutating the table must refuse and
    # the 48-byte footer must still carry the legacy magic.
    for mutate in (lambda: SUBSTITUTIONS.__setitem__(
                       BLOCK_CURRENT, CUCKOO_CANDIDATE),
                   lambda: SUBSTITUTIONS.__delitem__(BLOCK_CURRENT)):
        try:
            mutate()
        except (AttributeError, TypeError):  # mappingproxy has no setter
            pass
        else:
            raise AssertionError("substitution table mutated")
    footer = build_footer(0, 0, BLOCK_CURRENT, (0, 0), (0, 0))
    assert int.from_bytes(footer[40:48], "little") == BLOCK_LEGACY


import unittest as _unittest_1415
def _pinned_constants_refused_1415():
    # SUBSTITUTIONS rebound rewrote which magic the legacy footer
    # carries, the BLOCK/PAIR2 magics rebound moved the stored .rodata
    # values, CUCKOO_CANDIDATE rebound moved the immediate,
    # MASK32/MASK64 rebound moved the widths; any name deleted passed
    # unchecked.
    from tools import footer_magic_115 as mod
    names = ('BLOCK_LEGACY', 'BLOCK_CURRENT', 'PAIR2_WRITTEN',
             'PAIR2_CURRENT', 'CUCKOO_CANDIDATE', 'SUBSTITUTIONS',
             'MASK32', 'MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.build_footer(0, 0, 0x88E241B785F4CFF7, (0, 0), (0, 0))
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
        mod.SUBSTITUTIONS = {}
        try:
            refused()
        finally:
            mod.SUBSTITUTIONS = saved['SUBSTITUTIONS']
        del mod.BLOCK_LEGACY
        try:
            refused()
        finally:
            mod.BLOCK_LEGACY = saved['BLOCK_LEGACY']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    footer = mod.build_footer(0, 0, mod.BLOCK_CURRENT,
                              (0, 0), (0, 0))
    assert len(footer) == 48
    assert int.from_bytes(footer[40:48], 'little') == \
        mod.BLOCK_LEGACY
    assert mod.decode_gate(mod.BLOCK_LEGACY, 0) == (
        True, mod.BLOCK_CURRENT, 5, 'decode48')
    assert mod.encode_block_handle(300, 47) == b'\xac\x02\x2f'
    versioned = mod.build_footer(1, 0, mod.CUCKOO_CANDIDATE,
                                 (0, 0), (0, 0))
    assert len(versioned) == 53
    assert versioned[45:53] == \
        mod.CUCKOO_CANDIDATE.to_bytes(8, 'little')


class PinnedConstantsRefused1415(_unittest_1415.TestCase):
    def test_pinned_constants_refused_1415(self):
        _pinned_constants_refused_1415()
