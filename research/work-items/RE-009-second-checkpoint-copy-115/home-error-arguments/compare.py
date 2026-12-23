"""Trace the two text arguments and the numeric errno from the storage wrapper."""
import runpy
import struct
from pathlib import Path

parent = Path(__file__).resolve().parent.parent
display = runpy.run_path(str(parent / "home-error-display/compare.py"))
d = display["d"]
compare, read, at = d["compare"], d["read"], display["at"]
args = display["s"]
print("RE-009 #3910 home IO display arguments")
for offset, va, field in [(329, 0x5ca7380, 15), (454, 0x5cabde0, 16)]:
    assert display["edges"][offset] == va
    pad, = compare(args[offset], va, {field: (0x64df720, 0x167fa70)})
    assert pad == d["pad"] == d["rel"][args[72]]

count, low, high, switch = compare(pad, 0x167fa70, {
    189: (0x64e1ee0, 0x1681020),
    267: (0x455d90, None),
    293: (0x455ff0, None),
    852: (0x46d78c, None),
})
assert "do_count_chars" in d["symbols"][count][1]
assert display["slots"][479] == 0x1688c00
errno = d["rel"][args[479]]
digits, integral = compare(errno, 0x1688c00, {
    32: (0x46ea12, None),
    255: (0x64dfa00, 0x167e9d0),
})
assert "pad_integral" in d["symbols"][integral][1]


def data(src, va, size, project=None):
    a, b = read(src, size), at(va, size)
    print("data", hex(src), a.hex(), hex(va), b.hex())
    expected = project(a, True) if project is not None else a

    def matches(record):
        return (project(record, False) if project is not None else record) == expected

    assert matches(b)
    for i in range(size):
        assert not matches(b[:i] + bytes([b[i] ^ 1]) + b[i+1:])
    print("rejected", size)
    return expected


def dispatch(raw, source):
    base = switch - pad if source else 0x46d78c - 0x167fa70
    return [base + x for x in struct.unpack("<4i", raw)]


data(low, 0x455d90, 16)
data(high, 0x455ff0, 16)
offsets = data(switch, 0x46d78c, 16, dispatch)
print("padding targets", offsets)
assert offsets == [876, 913, 917, 876]
assert data(digits, 0x46ea12, 200) == b"".join(b"%02d" % i for i in range(100))
