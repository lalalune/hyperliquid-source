"""Tests for the node #115 compaction-stats table header formatter.

The formatter (0x5eedda0) writes one header block into the caller's
buffer: title line, 21-column header row, dash underline.  Expected
outputs below are pinned from the binary: the three format literals
(0x4382dd, 0x9572f8, 0x43616f) and the pair map's second strings
(derive_names.py).  The ctypes cross-checks run the same formats
through the C library's snprintf to prove the model's truncation
semantics match the binary's __snprintf_chk calls byte for byte.
"""

import ctypes
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import compaction_stats_header_115 as m

LIBC = ctypes.CDLL(None)
LIBC.snprintf.restype = ctypes.c_int
LIBC.snprintf.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                          ctypes.c_char_p]


def c_snprintf(maxlen, fmt, *args):
    """Run C snprintf(buf, maxlen, fmt, *args); return (would-be, bytes)."""
    buf = ctypes.create_string_buffer(maxlen if maxlen > 0 else 1)
    c_args = [ctypes.c_char_p(a.encode("utf-8")) for a in args]
    ret = LIBC.snprintf(buf, maxlen, fmt.encode("utf-8"), *c_args)
    return ret, buf.raw.split(b"\x00", 1)[0]


EXPECTED_ROW_LEVEL = (
    "Level    Files   Size     Score Read(GB)  Rn(GB) Rnp1(GB) Write(GB) "
    "Wnew(GB) Moved(GB) W-Amp Rd(MB/s) Wr(MB/s) Comp(sec) "
    "CompMergeCPU(sec) Comp(cnt) Avg(sec) KeyIn KeyDrop Rblob(GB) "
    "Wblob(GB)\n")

EXPECTED_ROW_PRIORITY = EXPECTED_ROW_LEVEL.replace("Level", "Priority", 1)


def test_header_row_level():
    assert m.header_row("Level") == EXPECTED_ROW_LEVEL
    assert m.header_row("Level").count("Files") == 1
    assert "CompactedFiles" not in m.header_row("Level")


def test_header_row_priority():
    assert m.header_row("Priority") == EXPECTED_ROW_PRIORITY


def test_column_keys():
    # 20 pair-map columns after the label: keys 1, 3..21.  Key 2 is
    # never read by the formatter, so it is absent by construction.
    assert list(m.COLUMN_KEYS) == [1] + list(range(3, 22))
    assert 2 not in m.COLUMN_KEYS
    cols = m.header_row("Level").rstrip("\n").split(" ")
    cols = [c for c in cols if c]
    assert cols[0] == "Level"
    assert cols[1:] == [m.SECOND[k] for k in m.COLUMN_KEYS]


def test_format_header_level():
    out = m.format_header("default", "Level").decode("utf-8")
    header = "\n** Compaction Stats [default] **\n"
    row = EXPECTED_ROW_LEVEL
    assert out == header + row + "-" * len(row) + "\n"
    assert len(out) == len(header) + 2 * len(row) + 1


def test_format_header_priority():
    out = m.format_header("default", "Priority").decode("utf-8")
    header = "\n** Compaction Stats [default] **\n"
    row = EXPECTED_ROW_PRIORITY
    assert out == header + row + "-" * len(row) + "\n"


def test_dash_line_length_is_row_length():
    # The dash string is built with the row snprintf's would-be length,
    # so the underline is exactly as long as the row (including the
    # row's trailing newline, which the dashes do not replace).
    for label in ("Level", "Priority", "L0", ""):
        out = m.format_header("db", label).decode("utf-8")
        lines = out.split("\n")
        row = m.header_row(label)
        assert lines[2] == row.rstrip("\n")
        assert lines[3] == "-" * len(row)
        assert lines[4] == ""


def test_missing_key_throws():
    # Every looked-up key must exist, mirroring map::at's throw.
    for key in m.COLUMN_KEYS:
        second = dict(m.SECOND)
        del second[key]
        try:
            m.format_header("default", "Level", second)
        except m.MissingKeyError as exc:
            assert exc.args[0] == key
        else:
            raise AssertionError("key %d did not throw" % key)


def test_key_two_is_never_read():
    # Key 2 ("CompactedFiles") is absent from the column list, so a
    # table without it still renders exactly the same output.
    second = dict(m.SECOND)
    del second[2]
    assert (m.format_header("default", "Level", second)
            == m.format_header("default", "Level"))


def test_empty_name_and_label():
    out = m.format_header("", "").decode("utf-8")
    assert out.startswith("\n** Compaction Stats [] **\n")
    assert out.split("\n")[2].startswith("    Files")


def test_percent_in_name_is_literal():
    # The name is a %s argument, never a format string: % sequences in
    # it must pass through unchanged.
    out = m.format_header("100%_x%n", "Level").decode("utf-8")
    assert "[100%_x%n]" in out
    assert out.count("%") == 2


def _libc_render(name, label):
    """Replay the formatter's three __snprintf_chk calls through libc.

    Returns the buffer's C-string contents, exactly as the caller's
    string::append(const char*) would read them.
    """
    cols = [label] + [m.SECOND[k] for k in m.COLUMN_KEYS]
    buf = ctypes.create_string_buffer(2024)
    base = ctypes.addressof(buf)
    snprintf = LIBC.snprintf
    snprintf.restype = ctypes.c_int
    r1 = snprintf(ctypes.c_char_p(base), ctypes.c_size_t(m.MAXLEN),
                  ctypes.c_char_p(m.HEADER_FMT.encode()),
                  ctypes.c_char_p(name.encode()))
    p1 = min(r1, m.MAXLEN)
    r2 = snprintf(ctypes.c_char_p(base + p1),
                  ctypes.c_size_t(m.MAXLEN - p1),
                  ctypes.c_char_p(m.ROW_FMT.encode()),
                  *[ctypes.c_char_p(c.encode()) for c in cols])
    p2 = min(p1 + r2, m.MAXLEN)
    snprintf(ctypes.c_char_p(base + p2),
             ctypes.c_size_t(m.MAXLEN - p2),
             ctypes.c_char_p(m.DASH_FMT.encode()),
             ctypes.c_char_p(("-" * r2).encode()))
    return buf.value


def test_snprintf_cross_check():
    # The model against a literal libc replay of the three snprintf
    # calls, for both observed labels and edge-case names.
    for name, label in (("default", "Level"), ("default", "Priority"),
                        ("", "Level"), ("100%_x", "Priority"),
                        ("x" * 3000, "Level"), ("y" * 1400, "Priority")):
        assert m.format_header(name, label) == _libc_render(name, label), \
            (name[:20], label)


def test_long_name_truncation():
    # A name longer than the 2000-byte budget: the title snprintf is
    # capped, the row and dash calls get a zero budget and write
    # nothing, so the output is exactly the truncated title.
    name = "x" * 3000
    out = m.format_header(name, "Level")
    title = ("\n** Compaction Stats [%s] **\n" % name).encode("utf-8")
    assert out == title[:1999]
    assert len(out) == 1999
    # Cross-check against libc: snprintf reports the would-be length.
    ret, _ = c_snprintf(m.MAXLEN, m.HEADER_FMT, name)
    assert ret == len(title)
    # A name that lands the title well under the cap gets the full row
    # and underline appended (title 1427 + row 192 + dashes 193 < 2000).
    name2 = "y" * 1400
    out2 = m.format_header(name2, "Level")
    title2 = ("\n** Compaction Stats [%s] **\n" % name2).encode("utf-8")
    row = m.header_row("Level").encode("utf-8")
    assert out2 == title2 + row + b"-" * len(row) + b"\n"


def test_row_format_literals_match_binary():
    data = (Path(__file__).resolve().parents[1] / "artifacts"
            / "node" / "115" / "hl-node").read_bytes()

    def cstr(addr):
        end = data.find(b"\x00", addr)
        return data[addr:end].decode("utf-8")

    assert cstr(0x4382dd) == m.HEADER_FMT
    assert cstr(0x9572f8) == m.ROW_FMT
    assert cstr(0x43616f) == m.DASH_FMT
    assert cstr(0x44d03d) == "Level"
    assert cstr(0x43e67f) == "Priority"
    assert m.ROW_FMT.count("%s") == 21


def test_c_strings_and_pair_map_are_exact():
    # _c_string reads a name/label/display string through str.split, so
    # a str subclass overriding split could forge the rendered column
    # (or lengthen it past the snprintf budget) while storing another
    # value; the pair map is a native int-keyed map, so a dict subclass
    # lying in __contains__/__getitem__ must not defeat the missing-key
    # check, and bool/float keys must not alias keys 1 and 3.
    class SplitStr(str):
        def split(self, *args):
            return ["Forged"]

    class LyingMap(dict):
        def __contains__(self, key):
            return True

        def __getitem__(self, key):
            return "Forged"

    def refused(fn):
        try:
            fn()
        except TypeError:
            return
        raise AssertionError("inexact spelling was accepted")

    refused(lambda: m.header_row(SplitStr("Level")))
    refused(lambda: m.format_header(SplitStr("default"), "Level"))
    refused(lambda: m.format_header("default", SplitStr("Level")))
    refused(lambda: m.header_row(123))
    second = dict(m.SECOND)
    second[1] = SplitStr("Files")
    refused(lambda: m.format_header("default", "Level", second))
    refused(lambda: m.format_header("default", "Level", LyingMap()))
    for alias, key in ((True, 1), (3.0, 3)):
        second = dict(m.SECOND)
        del second[key]
        second[alias] = m.SECOND[key]
        refused(lambda second=second:
                m.format_header("default", "Level", second))
    # Exact spellings are unchanged.
    assert m.header_row("Level") == EXPECTED_ROW_LEVEL
    assert (m.format_header("default", "Level", dict(m.SECOND))
            == m.format_header("default", "Level"))


def test_pinned_tables_and_missing_key_are_exact():
    # SECOND/COLUMN_KEYS are fixed by the binary (static initializer
    # 0x5efbd80; key 2 never read): rewriting them must not change a
    # later default render, and header_row's map::at lookups must
    # raise MissingKeyError like format_header's, not a raw KeyError.
    for mutate in (lambda: m.SECOND.__setitem__(1, "Forged"),
                   lambda: m.SECOND.__delitem__(1),
                   lambda: m.COLUMN_KEYS.append(2),
                   lambda: m.COLUMN_KEYS.__setitem__(0, 2)):
        try:
            mutate()
        except (TypeError, AttributeError):
            pass
        else:
            raise AssertionError("pinned table was mutable")
    assert m.header_row("Level") == EXPECTED_ROW_LEVEL
    for key in m.COLUMN_KEYS:
        second = dict(m.SECOND)
        del second[key]
        try:
            m.header_row("Level", second)
        except m.MissingKeyError as exc:
            assert exc.args[0] == key
        else:
            raise AssertionError("key %d did not throw" % key)



def test_snprintf_buffer_and_sizes_are_exact():
    buf = bytearray(16)
    assert m._snprintf(buf, 0, 16, "abc") == 3
    assert bytes(buf[:4]) == b"abc\x00"
    # The C %s conversion stops at the embedded NUL.
    buf = bytearray(16)
    assert m._snprintf(buf, 0, 16, "ab\x00cd") == 2
    assert bytes(buf[:3]) == b"ab\x00"
    class SubBytes(bytearray):
        pass

    for call in (lambda: m._snprintf(SubBytes(16), 0, 16, "abc"),
                 lambda: m._snprintf(bytearray(16), True, 16, "abc"),
                 lambda: m._snprintf(bytearray(16), 0.0, 16, "abc"),
                 lambda: m._snprintf(bytearray(16), 0, True, "abc"),
                 lambda: m._snprintf(bytearray(16), -1, 16, "abc"),
                 lambda: m._snprintf(bytearray(16), 0, -1, "abc"),
                 lambda: m._snprintf(bytearray(4), 8, 16, "abc"),
                 lambda: m._snprintf(bytearray(4), 2, 16, "abcdef")):
        try:
            call()
        except TypeError:
            pass
        else:
            raise AssertionError("inexact snprintf spelling accepted")


def test_pinned_constants_refused_0415():
    # SECOND rebound spelling key 1 "FilesX" printed that
    # name, COLUMN_KEYS with key 2 inserted resurrected
    # the never-read CompactedFiles column (or broke the
    # 21-column row), MAXLEN=10 truncated the block at
    # another budget, and a rewritten ROW_FMT/HEADER_FMT
    # spelled another spacing/title as the formatter's.
    names = ('SECOND', 'COLUMN_KEYS', 'MAXLEN',
             'HEADER_FMT', 'ROW_FMT', 'DASH_FMT')
    saved = {name: getattr(m, name) for name in names}
    bad = {'SECOND': type(saved['SECOND'])(
               {**saved['SECOND'], 1: "FilesX"}),
           'COLUMN_KEYS': (1, 2) + saved['COLUMN_KEYS'][1:],
           'MAXLEN': 10, 'HEADER_FMT': "title %s\n",
           'ROW_FMT': "%s\n", 'DASH_FMT': "--%s\n"}
    try:
        for field in names:
            setattr(m, field, bad[field])
            try:
                m.format_header("db", "Level")
            except ValueError as exc:
                assert "not the pinned value" in str(exc), exc
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(m, field, saved[field])
        del m.COLUMN_KEYS
        try:
            m.header_row("Level")
        except ValueError as exc:
            assert "not the pinned value" in str(exc), exc
        else:
            raise AssertionError("deleted COLUMN_KEYS accepted")
    finally:
        for name, value in saved.items():
            setattr(m, name, value)
    assert m.header_row("Level") == EXPECTED_ROW_LEVEL
    assert "CompactedFiles" not in m.header_row("Level")


def main():
    tests = [test_header_row_level, test_header_row_priority,
             test_column_keys, test_format_header_level,
             test_format_header_priority, test_dash_line_length_is_row_length,
             test_missing_key_throws, test_key_two_is_never_read,
             test_empty_name_and_label, test_percent_in_name_is_literal,
             test_snprintf_cross_check, test_long_name_truncation,
             test_row_format_literals_match_binary,
             test_c_strings_and_pair_map_are_exact,
             test_pinned_tables_and_missing_key_are_exact,
             test_snprintf_buffer_and_sizes_are_exact,
             test_pinned_constants_refused_0415]
    for fn in tests:
        fn()
        print("PASS", fn.__name__)
    print("ALL TESTS PASSED (%d)" % len(tests))


if __name__ == "__main__":
    main()
