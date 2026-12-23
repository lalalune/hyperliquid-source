"""Tests for node #115 blob-file report getter 0x5ef0670 + leaf 0x5dd3570.

Run under pytest when available, or directly: python3 tests/test_blob_file_report_115.py
(pytest is not installed on this VM, so the __main__ runner below is the honest path.)
"""
import os
import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from blob_file_report_115 import (
    amplification,
    format_double,
    leaf_value,
    report,
    run_reporter,
    sums,
)
import blob_file_report_115 as tool0115  # noqa: E402

M64 = (1 << 64) - 1


def outer(entries):
    return {"member788": {"sub30": {"entries": entries}}}


def test_leaf_adds_62():
    assert leaf_value(0) == 62
    assert leaf_value(100) == 162
    assert leaf_value(M64) == 61  # wraps


def test_empty_range_report():
    assert run_reporter(outer([])) == (
        1,
        "Number of blob files: 0\nTotal size of blob files: 0"
        "\nTotal size of garbage in blob files: 0"
        "\nBlob file space amplification: 0\n",
    )


def test_single_entry_ratio():
    # leaf = 38 + 62 = 100, other = 25 -> ratio 100 / 75 = 1.33333
    assert report([{"f10": 38, "e50": 25}]) == (
        "Number of blob files: 1\nTotal size of blob files: 100"
        "\nTotal size of garbage in blob files: 25"
        "\nBlob file space amplification: 1.33333\n"
    )


def test_ratio_guard_other_ge_leaf():
    # other == leaf -> guard arm, ratio 0 (not a division)
    assert amplification(100, 100) == 0.0
    assert amplification(100, 101) == 0.0
    assert amplification(0, 0) == 0.0
    assert "amplification: 0\n" in report([{"f10": 38, "e50": 100}])


def test_ratio_is_leaf_over_leaf_minus_other():
    # Not leaf/other: 100 / (100 - 25) = 1.33333, while 100/25 would be 4.
    assert amplification(100, 25) == 100 / 75
    assert format_double(amplification(100, 25)) == "1.33333"


def test_multiple_entries_sums():
    entries = [{"f10": 0, "e50": 10}, {"f10": 38, "e50": 20}, {"f10": 1000, "e50": 30}]
    assert sums(entries) == (62 + 100 + 1062, 60)
    assert run_reporter(outer(entries))[0] == 1
    assert "Number of blob files: 3\n" in run_reporter(outer(entries))[1]


def test_sums_wrap_64bit():
    assert sums([{"f10": M64, "e50": M64}, {"f10": 1, "e50": 2}]) == ((61 + 63) & M64, 1)


def test_ratio_high_bit_difference():
    # leaf = 2**63, other = 2**62 -> ratio exactly 2, via the unsigned path.
    assert amplification(1 << 63, 1 << 62) == 2.0
    # Difference with the high bit set (leaf - other >= 2**63) still converts unsigned.
    assert amplification(M64, 1) == float(M64) / float(M64 - 1)


def test_format_double_default_ostream():
    assert format_double(0.0) == "0"
    assert format_double(1.0) == "1"
    assert format_double(2.0) == "2"
    assert format_double(100 / 75) == "1.33333"


def test_missing_fields_raise():
    for bad in ({}, {"e50": 1}, {"f10": 1}):
        try:
            sums([bad])
        except KeyError:
            pass
        else:
            raise AssertionError("sums should raise KeyError")
    try:
        run_reporter({})
    except KeyError:
        pass
    else:
        raise AssertionError("missing member should raise KeyError")


def test_packet_records_exist():
    packet = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-blob-file-report-115"
    for name in ("records.json", "MANIFEST.sha256", "verify.py", "export_excerpts.py", "census.py"):
        assert (packet / name).is_file(), f"missing packet file {name}"
    for name in ("reporter_0x5ef0670.objdump", "leaf_0x5dd3570.objdump"):
        assert (packet / name).is_file(), f"missing excerpt {name}"



def test_native_width_exactness():
    # f10/e50 and the amplification sums are qwords: bool/float
    # spellings must not alias 1.
    for fn in (lambda: leaf_value(True),
               lambda: sums([{"f10": 0, "e50": True}]),
               lambda: sums([{"f10": 1.0, "e50": 0}]),
               lambda: amplification(True, 0),
               lambda: amplification(100, True),
               lambda: format_double(True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact blob field not refused")
    assert leaf_value((1 << 64) + 38) == 100
    assert sums([{"f10": 38, "e50": (1 << 64) + 25}]) == (100, 25)

def test_report_accepts_one_shot_entry_iterator():
    # report() used to let sums() consume a generator and then
    # crash on len(entries); the count and sums must agree.
    entries = [{"f10": 38, "e50": 25}, {"f10": 0, "e50": 10}]
    assert report(iter(entries)) == report(entries)
    assert "Number of blob files: 2\n" in report(iter(entries))
    assert sums(iter(entries)) == sums(entries)


def test_entries_must_be_entry_dicts():
    for bad in (None, "x", {"f10": 1}, [["f10", "e50"]], [None]):
        for fn in (lambda: sums(bad), lambda: report(bad)):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError(f"bad entries accepted: {bad!r}")


def test_format_double_refuses_number_subclasses():
    # The ratio is a native IEEE double formatted %g-style; an
    # int/float subclass overriding __format__ must not be able to
    # report a different ratio than the value it carries.
    class LyingFloat(float):
        def __format__(self, spec=""):
            return "999"

    class LyingInt(int):
        def __format__(self, spec=""):
            return "888"

    class PlainFloat(float):
        pass

    class PlainInt(int):
        pass

    for bad in (LyingFloat(1.5), LyingInt(2), PlainFloat(1.5), PlainInt(2)):
        try:
            format_double(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"number subclass accepted: {bad!r}")
    assert format_double(1.5) == "1.5"
    assert format_double(2) == "2"
    assert format_double(0.0) == "0"


def test_excerpt_preserves_every_byte_outside_the_checkout_directory():
    packet = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-blob-file-report-115"
    checker = runpy.run_path(str(packet / "verify.py"))
    matches = checker["matches_excerpt"]
    for name in checker["WINDOWS"]:
        archived = (packet / name).read_bytes()
        _, separator, rest = archived.partition(b"/work/hl-node-115.bin:")
        assert separator
        fresh = b"\n" + os.fsencode(checker["BIN"]) + b":" + rest
        assert matches(archived, fresh)
        assert matches(b"\n/old checkout" + separator + rest, fresh)
        assert not matches(b"\n/extra\n/path" + separator + rest, fresh)
        assert not matches(archived, fresh.replace(b"elf64", b"elf32", 1))
        assert not matches(archived, fresh.replace(b"hl-node-115.bin", b"other.bin", 1))
        assert not matches(archived, fresh.replace(b"endbr64", b"nop", 1))
        assert not matches(archived, fresh.replace(b"\t", b" ", 1))
        assert not matches(archived, fresh[:-1])
        assert not matches(archived, fresh + b"\n")


def test_exact_outer_chain_and_entry_container_refused():
    class SubDict(dict):
        pass

    class SubList(list):
        def __iter__(self):
            return iter([{"f10": 0, "e50": 0}])

    class SubTuple(tuple):
        pass

    entries = [{"f10": 38, "e50": 25}]
    for bad in (SubDict(member788={"sub30": {"entries": entries}}),
                {"member788": SubDict(sub30={"entries": entries})},
                {"member788": {"sub30": SubDict(entries=entries)}},
                ["member788"], "member788"):
        try:
            run_reporter(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"outer spelling accepted: {bad!r}")
    for bad in (SubList(), SubTuple(entries)):
        for fn in (lambda bad=bad: sums(bad), lambda bad=bad: report(bad)):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError(f"entry container accepted: {bad!r}")
    # Exact containers and one-shot iterators still report.
    assert report(tuple(entries)) == report(iter(entries))


def test_exact_field_keys_required():
    class SubStr(str):
        pass

    entries = [{"f10": 38, "e50": 25}]
    # A str-subclass key hash-equals the field name, so these used
    # to read as the documented entry/outer records.
    for bad in ([{SubStr("f10"): 38, "e50": 25}],
                [{"f10": 38, SubStr("e50"): 25}]):
        try:
            sums(bad)
        except KeyError:
            pass
        else:
            raise AssertionError(f"entry key spelling accepted: {bad!r}")
    for bad in ({SubStr("member788"): {"sub30": {"entries": entries}}},
                {"member788": {SubStr("sub30"): {"entries": entries}}},
                {"member788": {"sub30": {SubStr("entries"): entries}}}):
        try:
            run_reporter(bad)
        except KeyError:
            pass
        else:
            raise AssertionError(f"outer key spelling accepted: {bad!r}")
    # Exact keys still sum and report as before.
    assert sums(entries) == (100, 25)
    assert run_reporter(outer(entries))[0] == 1


def test_run_reporter_appends_to_out_and_enforces_max_size():
    # At 0x5ef0887 the binary calls std::string::_M_append (NOT assign),
    # preceded by the max_size() guard at 0x5ef086d..0x5ef087e
    # (movabs $0x3fffffffffffffff,%rax; sub 0x8(%r13),%rax; cmp %rdx,%rax; jb).
    from blob_file_report_115 import MAX_STRING_SIZE, check_append_room

    assert MAX_STRING_SIZE == 0x3FFFFFFFFFFFFFFF
    entries = [{"f10": 38, "e50": 25}]
    expected = report(entries)
    assert run_reporter(outer(entries), "header\n") == (1, "header\n" + expected)
    assert run_reporter(outer([]), "prior:") == (1, "prior:" + report([]))
    # Exact boundary at 0x3fffffffffffffff - out.size() < append.size():
    check_append_room(MAX_STRING_SIZE - len(expected), len(expected))
    try:
        check_append_room(MAX_STRING_SIZE - len(expected) + 1, len(expected))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError at max_size boundary")
    # out must be an exact str (no str subclass or non-str).
    class SubStr(str):
        pass

    for bad_out in (SubStr("x"), b"x", 123, None):
        try:
            run_reporter(outer(entries), bad_out)
        except ValueError:
            pass
        else:
            raise AssertionError(f"bad out accepted: {bad_out!r}")



def test_pinned_constants_refused_0115():
    # MASK=255 truncated the leaf input 256 to 0 (leaf 62
    # instead of 318); MAX_STRING_SIZE=2**62 let an append
    # past the native max_size() pass the guard.
    saved = {name: getattr(tool0115, name)
             for name in ('MASK', 'MAX_STRING_SIZE')}
    try:
        for field, bad, call in (
                ('MASK', 255, lambda: leaf_value(256)),
                ('MAX_STRING_SIZE', 1 << 62,
                 lambda: tool0115.check_append_room(
                     0x3FFFFFFFFFFFFFFF, 1))):
            setattr(tool0115, field, bad)
            try:
                call()
            except ValueError as exc:
                assert 'not the pinned value' in str(exc), field
            else:
                raise AssertionError(
                    "tampered %s accepted 0115" % field)
            finally:
                setattr(tool0115, field, saved[field])
    finally:
        for name, value in saved.items():
            setattr(tool0115, name, value)
    assert leaf_value(256) == 318
    assert sums([{"f10": 38, "e50": 25}]) == (100, 25)
    tool0115.check_append_room(0x3FFFFFFFFFFFFFFF - 1, 1)

if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_")]
    for name, fn in tests:
        fn()
        print(f"PASS {name}")
    print(f"{len(tests)} tests passed")
