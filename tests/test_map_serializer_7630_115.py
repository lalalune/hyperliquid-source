"""Tests for the node #115 options-map serializer model (0x6097630)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from map_serializer_7630_115 import (
    BLOCK_A,
    BLOCK_B,
    BLOCK_C,
    SKIP,
    dispatch_full,
    emit_entry,
    serialize_map,
)


def entry(**kw):
    base = {
        "verification": 0,
        "flags": 0,
        "type": 1,
        "name": "opt",
        "value": "v",
        "serialize_error": 0,
        "rec_d9_bit0": False,
        "rec_d9_bit7": False,
    }
    base.update(kw)
    return base


def test_dispatch_block_a():
    # ConfigOptions+0x04 == 0 takes block A for every surviving entry.
    assert dispatch_full(0, 0, 1, 0, 0, False, False)[0] == BLOCK_A
    assert dispatch_full(0, 0, 21, 0, 0, True, True)[0] == BLOCK_A
    assert dispatch_full(3, 0, 22, 0, 99, False, False)[0] == BLOCK_A


def test_dispatch_skip_verification():
    # Verification 4 and 5 are both dropped at the map level.
    assert dispatch_full(4, 0, 1, 0, 0, False, False)[0] == SKIP
    assert dispatch_full(5, 0, 1, 0, 0, False, False)[0] == SKIP
    assert dispatch_full(5, 0, 21, 1, 2, True, False)[0] == SKIP


def test_dispatch_skip_flags():
    assert dispatch_full(0, 0x2000, 1, 0, 0, False, False)[0] == SKIP
    assert dispatch_full(0, 0x2001, 1, 0, 0, False, False)[0] == SKIP
    # Other flag bits do not skip.
    assert dispatch_full(0, 0x1000, 1, 0, 0, False, False)[0] == BLOCK_A


def test_dispatch_block_b():
    # +0x04 != 0 and record+0xd9 bit 0 set -> block B (ConfigOptions copy).
    assert dispatch_full(0, 0, 1, 1, 0, True, False)[0] == BLOCK_B
    assert dispatch_full(0, 0, 22, 7, 2, True, True)[0] == BLOCK_B


def test_dispatch_block_c():
    # +0x04 != 0, bit 0 clear, type 21/22 -> block C.
    assert dispatch_full(0, 0, 21, 1, 0, False, False)[0] == BLOCK_C
    assert dispatch_full(0, 0, 22, 1, 2, False, True)[0] == BLOCK_C
    # +0x28 == 2 also admits block C when bit 7 is set.
    assert dispatch_full(0, 0, 21, 1, 2, False, True)[0] == BLOCK_C
    # +0x28 != 2 with bit 7 set skips.
    assert dispatch_full(0, 0, 21, 1, 0, False, True)[0] == SKIP


def test_dispatch_skip_other_types():
    # +0x04 != 0, bit 0 clear, type outside {21, 22} -> skip.
    assert dispatch_full(0, 0, 1, 1, 0, False, False)[0] == SKIP
    assert dispatch_full(0, 0, 20, 1, 2, False, False)[0] == SKIP
    assert dispatch_full(0, 0, 23, 1, 2, False, False)[0] == SKIP


def test_emit_entry():
    assert emit_entry("", "opt", "v", "; ") == "opt=v; "
    assert emit_entry("pre.", "opt", "v", "; ") == "pre.opt=v; "
    # Empty value emits nothing.
    assert emit_entry("", "opt", "", "; ") == ""
    assert emit_entry("pre.", "opt", "", "; ") == ""


def test_serialize_map_empty_range():
    assert serialize_map([]) == (0, "")


def test_serialize_map_basic():
    code, out = serialize_map([
        entry(name="a", value="1"),
        entry(name="b", value="2"),
    ])
    assert code == 0
    assert out == "a=1; b=2; "


def test_serialize_map_skips():
    code, out = serialize_map([
        entry(name="a", value="1"),
        entry(name="gone4", value="x", verification=4),
        entry(name="gone5", value="x", verification=5),
        entry(name="goneflag", value="x", flags=0x2000),
        entry(name="empty", value=""),
        entry(name="b", value="2"),
    ])
    assert code == 0
    assert out == "a=1; b=2; "


def test_serialize_map_error_propagates_and_stops():
    code, out = serialize_map([
        entry(name="a", value="1"),
        entry(name="bad", value="x", serialize_error=3),
        entry(name="c", value="3"),
    ])
    assert code == 3
    assert out == "a=1; "


def test_serialize_map_block_b_and_c_paths():
    # +0x04 != 0: bit0 entries go block B, type-21/22 entries block C,
    # other types are skipped; all three emit the same text shape.
    code, out = serialize_map([
        entry(name="b1", value="1", rec_d9_bit0=True),
        entry(name="c1", value="2", type=21),
        entry(name="skip", value="9", type=3),
        entry(name="c2", value="3", type=22),
    ], opts_plus04=1, opts_plus28=2)
    assert code == 0
    assert out == "b1=1; c1=2; c2=3; "


def test_native_width_fields():
    # Verification, type, flags and ConfigOptions+0x28 are dwords.
    code, out = serialize_map(
        [entry(name="a", value="1", verification=(1 << 32) + 4)])
    assert (code, out) == (0, "")  # verification 4 skips
    code, out = serialize_map(
        [entry(name="a", value="1", flags=(1 << 32) + 0x2000)])
    assert (code, out) == (0, "")  # skip bit at dword width
    code, out = serialize_map(
        [entry(name="a", value="1", type=(1 << 32) + 21, rec_d9_bit7=True)],
        opts_plus04=(1 << 32) + 1, opts_plus28=(1 << 32) + 2)
    assert (code, out) == (0, "a=1; ")  # type 21, opts read as 1/2
    # +0x04 is a byte at 0x6097747. Type 1 reaches the serializer
    # through block A only when that byte is zero.
    assert dispatch_full(0, 0, 1, 0x100, 0, False, False)[0] == BLOCK_A
    assert dispatch_full(0, 0, 1, 0x101, 0, False, False)[0] == SKIP
    # Status 256 reads as OK. A subsequent error stops the walk and
    # preserves the text already emitted.
    code, out = serialize_map(
        [entry(name="a", value="1", serialize_error=256),
         entry(name="b", value="2", serialize_error=259),
         entry(name="c", value="3")])
    assert (code, out) == (3, "a=1; ")


def test_native_width_exactness():
    # Dword fields, the +0x04 byte and the status byte: bool must
    # not alias 1; fields on skipped arms stay unread.
    for fn in (lambda: dispatch_full(True, 0, 1, 0, 0, False, False),
               lambda: dispatch_full(0, True, 1, 0, 0, False, False),
               lambda: dispatch_full(0, 0, 1, True, 0, False, False),
               lambda: dispatch_full(0, 0, True, 1, 0, False, False),
               lambda: dispatch_full(0, 0, 21, 1, True, False, False),
               lambda: serialize_map([entry(serialize_error=True)])):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")
    assert dispatch_full(4, True, True, True, True,
                         False, False)[0] == SKIP
    assert dispatch_full(0, 0, True, 0, True, False, False)[0] == BLOCK_A


def test_record_bits_and_emission_text_are_exact():
    # The +0xd9 bits are bools: a truthy "false"/1 spelling must
    # not take block B or skip a type-21 entry. Bits on unread
    # arms stay unread (block A, and bit 7 when +0x28 == 2).
    for fn in (lambda: dispatch_full(0, 0, 1, 1, 0, "false", False),
               lambda: dispatch_full(0, 0, 1, 1, 0, 1, False),
               lambda: dispatch_full(0, 0, 21, 1, 0, False, "false"),
               lambda: serialize_map([entry(rec_d9_bit0="false")],
                                     opts_plus04=1)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("non-bool record bit not refused")
    assert dispatch_full(0, 0, 1, 0, 0, "false", "false")[0] == BLOCK_A
    assert dispatch_full(0, 0, 21, 1, 2, False, "false")[0] == BLOCK_C
    # Emission fields are exact text: a non-text name/value used
    # to crash with TypeError, a lone surrogate has no byte
    # spelling. An empty value still emits nothing unread.
    for fn in (lambda: emit_entry("", "opt", 1, "; "),
               lambda: emit_entry("", 1, "v", "; "),
               lambda: emit_entry("", "opt", "\ud800", "; "),
               lambda: serialize_map([entry(value=b"v")])):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("non-text emission field not refused")
    assert emit_entry(1, 1, "", 1) == ""
    assert serialize_map([entry(name="a", value="1")]) == (0, "a=1; ")



def test_serialize_map_entry_containers_are_exact():
    # entries is the documented list/tuple of exact dict records:
    # a dict/str/generator `entries` and subclass containers used
    # to be walked by keys/characters, consumed once, or accepted
    # with lying accessors, and non-dict entries crashed with
    # TypeError instead of refusing with ValueError.
    class _Dict(dict):
        pass

    class _List(list):
        pass

    class _Str(str):
        pass

    bad_key = entry()
    bad_key[_Str("extra")] = 1
    for fn in (lambda: serialize_map({0: entry()}),
               lambda: serialize_map("x"),
               lambda: serialize_map(e for e in [entry()]),
               lambda: serialize_map(_List([entry()])),
               lambda: serialize_map([_Dict(entry())]),
               lambda: serialize_map([(0, 0)]),
               lambda: serialize_map([bad_key])):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact entry container not refused")
    assert serialize_map((entry(name="a", value="1"),)) == (0, "a=1; ")
    assert serialize_map([entry(name="a", value="1")]) == (0, "a=1; ")


def test_missing_entry_fields_refuse_only_when_read():
    # A missing required field used to leak KeyError, and a
    # verification-skipped entry crashed on its unread flags.
    # Now a field actually read refuses with ValueError, while
    # absent fields on unread arms stay unread.
    for bad in ({}, {"verification": 0},
                {"verification": 0, "flags": 0},
                {"verification": 0, "flags": 0, "type": 1},
                {"verification": 0, "flags": 0, "type": 1,
                 "name": "a"}):
        try:
            serialize_map([bad])
        except ValueError:
            pass
        else:
            raise AssertionError("missing read field not refused")
    assert serialize_map([{"verification": 4}]) == (0, "")
    assert serialize_map(
        [{"verification": 0, "flags": 0x2000}]) == (0, "")
    assert serialize_map([entry(value="")]) == (0, "")
    no_name = entry(value="")
    del no_name["name"]
    assert serialize_map([no_name]) == (0, "")




import unittest as _unittest_2245
def _pinned_constants_refused_2245():
    # FLAGS_SKIP_BIT rebound to 0 dispatched a skipped entry to block_c;
    # BLOCK_B deleted was never read on the skip arm.
    import map_serializer_7630_115 as mod
    names = ('TYPE_21', 'TYPE_22', 'FLAGS_SKIP_BIT', 'SKIP', 'BLOCK_A',
             'BLOCK_B', 'BLOCK_C', 'OK',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.dispatch_full(0, 0x2000, 21, 1, 2, False, False)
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
        mod.FLAGS_SKIP_BIT = 0
        try:
            refused()
        finally:
            mod.FLAGS_SKIP_BIT = saved['FLAGS_SKIP_BIT']
        del mod.BLOCK_B
        try:
            refused()
        finally:
            mod.BLOCK_B = saved['BLOCK_B']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.dispatch_full(0, 0x2000, 21, 1, 2, False, False) == ('skip', 'flags & 0x2000')
    assert mod.dispatch_full(0, 0, 22, 1, 2, False, False)[0] == 'block_c'
    assert mod.serialize_map([]) == (0, '')
    assert mod.emit_entry('', 'k', 'v', '; ') == 'k=v; '



class PinnedConstantsRefused2245(_unittest_2245.TestCase):
    def test_pinned_constants_refused_2245(self):
        _pinned_constants_refused_2245()

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for t in tests:
        t()
    print(f"{len(tests)} tests passed")
