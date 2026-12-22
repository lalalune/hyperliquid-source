"""Tests for the node #115 value resolve-and-store model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_value_resolve_store_115.py

The hash callee (0x61c3530) is cited by contract in the packet, so
the tests inject a stub hash and pin the fold structure, the call
order, the seeds and the width truncation, not the hash itself.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from value_resolve_store_115 import (  # noqa: E402
    SEED_BYTE, SEED_FIRST, SEED_QWORD, SEED_SECOND,
    resolve_and_store)


def fresh_out():
    return bytearray(b"\xaa" * 16)


def test_direct_width_8_stores_full_qword():
    out = fresh_out()
    stored, value = resolve_and_store(8, out, value=0x1122334455667788)
    assert stored and value == 0x1122334455667788
    assert out[:8] == bytes.fromhex("8877665544332211")
    assert out[8:] == b"\xaa" * 8


def test_direct_width_4_stores_low_dword_only():
    out = fresh_out()
    stored, value = resolve_and_store(4, out, value=0x1122334455667788)
    assert stored and value == 0x1122334455667788
    assert out[:4] == bytes.fromhex("88776655")
    assert out[4:] == b"\xaa" * 12


def test_direct_width_2_stores_low_word_only():
    out = fresh_out()
    stored, _ = resolve_and_store(2, out, value=0x1122334455667788)
    assert stored
    assert out[:2] == bytes.fromhex("8877")
    assert out[2:] == b"\xaa" * 14


def test_direct_width_1_stores_low_byte_only():
    out = fresh_out()
    stored, _ = resolve_and_store(1, out, value=0x1122334455667788)
    assert stored
    assert out[:1] == b"\x88"
    assert out[1:] == b"\xaa" * 15


def test_direct_width_0_stores_nothing():
    out = fresh_out()
    stored, value = resolve_and_store(0, out, value=0x1122334455667788)
    assert not stored and value is None
    assert out == b"\xaa" * 16


def test_direct_unsupported_widths_store_nothing():
    for width in (3, 5, 6, 7, 9, 16, 0xFFFFFFFF):
        out = fresh_out()
        stored, value = resolve_and_store(width, out,
                                          value=0x1122334455667788)
        assert not stored, width
        assert value == 0x1122334455667788, width
        assert out == b"\xaa" * 16, width


def stub_hash_factory(results):
    calls = []

    def stub(data, seed):
        calls.append((data, seed))
        return results[len(calls) - 1]

    return stub, calls


def test_hash_fold_order_seeds_and_inputs():
    stub, calls = stub_hash_factory([0x1111, 0x2222, 0x3333, 0x4444])
    out = fresh_out()
    recorded = []
    stored, value = resolve_and_store(
        8, out, value=None, first=b"AB", second=b"CDEF",
        byte_input=0x5A, qword_input=0x0102030405060708,
        hash_fn=stub, calls=recorded)
    assert stored and value == (0x1111 ^ 0x2222 ^ 0x3333 ^ 0x4444)
    assert recorded == [
        (b"AB", SEED_FIRST),
        (b"CDEF", SEED_SECOND),
        (b"\x5a", SEED_BYTE),
        ((0x0102030405060708).to_bytes(8, "little"), SEED_QWORD),
    ]
    assert calls == recorded
    assert out[:8] == (0x1111 ^ 0x2222 ^ 0x3333 ^ 0x4444).to_bytes(8, "little")


def test_hash_fold_truncates_by_width():
    stub, _ = stub_hash_factory([0xFF, 0xF0, 0x0F, 0x100])
    out = fresh_out()
    stored, value = resolve_and_store(
        2, out, value=None, first=b"", second=b"",
        byte_input=0, qword_input=0, hash_fn=stub)
    # 0xFF ^ 0xF0 ^ 0x0F ^ 0x100 = 0x100
    assert stored and value == 0x100
    assert out[:2] == bytes.fromhex("0001")
    assert out[2:] == b"\xaa" * 14


def test_hash_path_width_0_makes_no_hash_call():
    calls = []

    def stub(data, seed):
        calls.append((data, seed))
        return 0xDEAD

    out = fresh_out()
    stored, value = resolve_and_store(
        0, out, value=None, first=b"AB", second=b"CD",
        byte_input=1, qword_input=2, hash_fn=stub)
    assert not stored and value is None
    assert calls == []
    assert out == b"\xaa" * 16


def test_hash_path_unsupported_width_still_folds_but_stores_nothing():
    stub, _ = stub_hash_factory([1, 2, 4, 8])
    out = fresh_out()
    stored, value = resolve_and_store(
        3, out, value=None, first=b"X", second=b"Y",
        byte_input=3, qword_input=4, hash_fn=stub)
    assert not stored and value == (1 ^ 2 ^ 4 ^ 8)
    assert out == b"\xaa" * 16


def test_byte_input_masked_to_one_byte():
    stub, _ = stub_hash_factory([0, 0, 0, 0])
    recorded = []
    resolve_and_store(8, fresh_out(), value=None, first=b"", second=b"",
                      byte_input=0x15A, qword_input=0,
                      hash_fn=stub, calls=recorded)
    assert recorded[2][0] == b"\x5a"


def test_qword_input_masked_to_64_bits():
    stub, _ = stub_hash_factory([0, 0, 0, 0])
    recorded = []
    resolve_and_store(8, fresh_out(), value=None, first=b"", second=b"",
                      byte_input=0, qword_input=1 << 70,
                      hash_fn=stub, calls=recorded)
    assert recorded[3][0] == (0).to_bytes(8, "little")


def test_packet_checks():
    here = os.path.dirname(__file__)
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-value-resolve-store-115", "records.json")
    records = json.load(open(packet))
    assert records["window"]["start"] == "0x5f09e90"
    assert records["window"]["end"] == "0x5f09faf"
    assert records["window"]["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["census"]["direct_calls"] == [
        "0x5f0ea4f", "0x5f0f7f0", "0x5f0f879", "0x5f0fe15", "0x5f10096"]
    sites = [c["site"] for c in records["in_window_calls"]]
    assert "0x5f09f3f" in sites  # first hash call
    assert "0x5f09f9a" in sites  # fourth hash call
    assert records["hash_fold"]["calls"][1]["seed"] == "0xd28aad72f49bd50b"


def test_packet_extent_controls():
    # Reassemble the saved objdump bytes including continuations. The packet
    # verifier independently decodes the actual .eh_frame and .text sections.
    from pathlib import Path
    import runpy

    packet = (Path(__file__).resolve().parents[1] / "research" / "work-items"
              / "RE-001-value-resolve-store-115")
    window = json.loads((packet / "records.json").read_text())["window"]
    check = runpy.run_path(str(packet / "verify.py"))["check_body"]
    frame = (packet / "frames.txt").read_text().splitlines()[0]
    start, end = (int(pc, 16) for pc in frame.split("pc=")[1].split(".."))
    body = bytearray()
    for row in (packet / "window-5f09e90.objdump.txt").read_text().splitlines():
        if ":\t" in row:
            address, octets, *_ = row.split("\t")
            assert int(address.rstrip(":"), 16) == start + len(body)
            body.extend(bytes.fromhex(octets))
    assert len(body) == end - start == 287
    check(window, start, end, body)
    flipped = bytearray(body)
    flipped[-1] ^= 1
    for record, data in ((dict(window, size_bytes=351), body),
                         (dict(window, end=hex(end + 64), size_bytes=351), body),
                         (window, body[:-1]), (window, flipped),
                         (dict(window, target_body_sha256="0" * 64), body)):
        try:
            check(record, start, end, data)
        except ValueError:
            continue
        raise AssertionError("accepted incorrect extent or body digest")


def test_native_width_exactness():
    # Bool width/value must not alias 1; out stays untouched.
    for kwargs in ({"host_width": True, "value": 7},
                   {"host_width": 8, "value": True}):
        out = fresh_out()
        try:
            resolve_and_store(out=out, **kwargs)
        except ValueError:
            pass
        else:
            raise AssertionError("bool field not refused: %r" % (kwargs,))
        assert out == fresh_out()
    # Wide-zero width is the early-return arm: value unread.
    out = fresh_out()
    assert resolve_and_store(1 << 32, out, value=True) == (False, None)
    assert out == fresh_out()
    # Bool byte input refuses before any hash call runs.
    calls = []
    try:
        resolve_and_store(8, fresh_out(), byte_input=True,
                          hash_fn=lambda d, s: 0, calls=calls)
    except ValueError:
        pass
    else:
        raise AssertionError("bool byte input not refused")
    assert calls == []
    # A bool hash result is not a qword result.
    try:
        resolve_and_store(8, fresh_out(),
                          hash_fn=lambda d, s: True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool hash result not refused")


def test_short_or_non_bytearray_out_refused_before_resolving():
    # Slice assignment would grow a short bytearray to the store
    # width instead of writing into an existing 8-byte slot.
    for bad_out in (bytearray(b"\xaa\xaa"), [0xAA] * 16, b"\xaa" * 16):
        calls = []
        try:
            resolve_and_store(8, bad_out, hash_fn=lambda d, s: 0,
                              calls=calls)
        except ValueError:
            pass
        else:
            raise AssertionError("bad out not refused: %r" % (bad_out,))
        assert calls == []
    short = bytearray(b"\xaa\xaa")
    try:
        resolve_and_store(8, short, value=0x1122334455667788)
    except ValueError:
        pass
    else:
        raise AssertionError("short out not refused on direct path")
    assert short == bytearray(b"\xaa\xaa")
    # Arms that store nothing never read out.
    assert resolve_and_store(0, short, value=7) == (False, None)
    stored, _ = resolve_and_store(3, short, value=7)
    assert not stored and short == bytearray(b"\xaa\xaa")


def test_pinned_widths_and_exact_hash_slices():
    import value_resolve_store_115 as subject
    # The width table is pinned: rewriting it must not turn a
    # width-1 store into a full-qword store.
    try:
        subject.WIDTH_BYTES[1] = 8
        raise AssertionError("WIDTH_BYTES mutation accepted")
    except TypeError:
        pass
    out = fresh_out()
    stored, _ = resolve_and_store(1, out, value=0x1122334455667788)
    assert stored and out[1] == 0xAA
    # Hash slices are raw byte buffers, validated before the first
    # hash call: a str/list/subclass spelling refuses with no call.
    class EvilBytes(bytes):
        def __bytes__(self):
            return b"EVIL"
    for first, second in (("abc", b"x"), (b"x", [1, 2]),
                          (EvilBytes(b"abc"), b"x"), (b"x", 3)):
        calls = []
        try:
            resolve_and_store(8, fresh_out(), first=first, second=second,
                              hash_fn=lambda d, s: 0, calls=calls)
        except ValueError:
            pass
        else:
            raise AssertionError("bad hash slice accepted: %r" % (first,))
        assert calls == []
    # A bytearray slice is read as its bytes.
    seen = []
    resolve_and_store(8, fresh_out(), first=bytearray(b"ab"),
                      second=memoryview(b"cd"),
                      hash_fn=lambda d, s: seen.append(d) or 0)
    assert seen[:2] == [b"ab", b"cd"]
    # A strided or multi-dimensional view is not the slice the
    # binary hashes: bytes() compacts/flattens it, so the hash
    # would run over bytes the caller never supplied. Refuse
    # before the first hash call.
    from array import array
    for first, second in (
            (memoryview(bytearray(b"aXbX"))[::2], b"x"),
            (b"x", memoryview(bytearray(b"ab"))[::-1]),
            (memoryview(array("B", b"abcd")).cast("B", [2, 2]), b"x")):
        calls = []
        try:
            resolve_and_store(8, fresh_out(), first=first, second=second,
                              hash_fn=lambda d, s: 0, calls=calls)
        except ValueError:
            pass
        else:
            raise AssertionError("strided/multi-dim slice accepted")
        assert calls == []


def test_out_shrunk_by_hash_fn_refused_before_store():
    # The hash callee can shrink out through its closure after
    # the pre-resolve check; the store must refuse instead of
    # regrowing the destroyed slot under slice assignment.
    for width, shrink_to in ((8, 0), (1, 4)):
        out = fresh_out()

        def shrink(data, seed, out=out, shrink_to=shrink_to):
            del out[shrink_to:]
            return 0x1122334455667788

        try:
            resolve_and_store(width, out, hash_fn=shrink)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "out shrunk to %d not refused" % shrink_to)
        assert len(out) == shrink_to
    # Growth/insertion shifts the slot just as surely as shrink.
    for mutate in (lambda o: o.insert(0, 0),
                   lambda o: o.extend(b"\xbb"),
                   lambda o: o.__setitem__(slice(8, 8), b"\xbb")):
        out = fresh_out()
        done = []
        def grow(data, seed, out=out, mutate=mutate, done=done):
            if not done:
                done.append(1); mutate(out)
            return 0x1122334455667788
        try:
            resolve_and_store(8, out, hash_fn=grow)
        except ValueError:
            pass
        else:
            raise AssertionError("out length change not refused")
        assert len(out) == 17
    # Control: an intact slot still stores on the hash path.
    out = fresh_out()
    stored, _ = resolve_and_store(8, out, hash_fn=lambda d, s: 1)
    assert stored and out[8:] == b"\xaa" * 8


def _run_all():
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    for name, fn in fns:
        fn()
        print("ok", name)
    print("all %d tests passed" % len(fns))

if __name__ == "__main__":
    _run_all()
