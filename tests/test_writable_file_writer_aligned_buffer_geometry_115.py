"""AlignedBuffer geometry checks for writable_file_writer_append115."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import writable_file_writer_append115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: " + label)


def refuses(fn, label):
    try:
        fn()
    except ValueError:
        check(True, label)
    except Exception as e:  # noqa: BLE001
        check(False, "%s (wrong %s)" % (label, type(e).__name__))
    else:
        check(False, label + " (accepted)")


def buf():
    return m.AlignedBuffer(4096, capacity=4096, cursize=10,
                           data=b"0123456789")


# Alignment/page geometry.
refuses(lambda: m.roundup(5, 0), "roundup zero alignment refused")
refuses(lambda: m.roundup(-5, 4096), "roundup negative size refused")
refuses(lambda: m.truncate_to_page(0, 100), "truncate zero page refused")
refuses(lambda: m.truncate_to_page(3, 100),
        "truncate non-power-of-two page refused")
check(m.roundup(4097, 4096) == 8192, "roundup genuine")
check(m.truncate_to_page(4096, 5000) == 4096, "truncate genuine")
refuses(lambda: m.AlignedBuffer(True), "bool alignment refused")
refuses(lambda: m.AlignedBuffer(2.0), "float alignment refused")
refuses(lambda: m.AlignedBuffer(4096, capacity=5, cursize=10,
                                data=b"0123456789"),
        "cursize past capacity refused at ctor")
refuses(lambda: m.AlignedBuffer(4096, capacity=4096, cursize=10,
                                data=b"0123"),
        "short data refused at ctor")

# Append size must lie in the source; cursize claims copied bytes only.
b = buf()
refuses(lambda: b.append(b"ab", 100), "append size past source refused")
check(b.cursize == 10, "append refusal leaves cursize intact")
refuses(lambda: b.append(b"ab", -1), "negative append size refused")
check(b.append(b"ab") == 2 and b.cursize == 12
      and bytes(b.data[:12]) == b"0123456789ab", "genuine append")

# size/refit/pad cannot claim bytes past capacity/cursize.
b = buf()
refuses(lambda: b.size(8192), "size past capacity refused")
check(b.cursize == 10 and b.remaining() == 4086,
      "size refusal leaves geometry intact")
refuses(lambda: b.refit_tail(8, 100), "tail past cursize refused")
check(b.cursize == 10 and len(b.data) == 10,
      "refit refusal leaves data intact")
b.refit_tail(8, 2)
check(b.cursize == 2 and bytes(b.data[:2]) == b"89", "genuine refit")
b = m.AlignedBuffer(4096, capacity=1000, cursize=1000, data=bytes(1000))
refuses(lambda: b.pad_to_alignment(0), "pad past capacity refused")
refuses(lambda: buf().pad_to_alignment(256), "non-byte padding refused")

# Allocate copy range must lie in the old buffer.
b = buf()
refuses(lambda: b.allocate_new_buffer(4096, True, 0, 100),
        "copy length past old buffer refused")
check(b.cursize == 10 and len(b.data) == 10 and b.capacity == 4096,
      "allocate refusal leaves buffer intact")
refuses(lambda: b.allocate_new_buffer(-1),
        "negative requested capacity refused")
refuses(lambda: b.allocate_new_buffer(4096, True, -5, 5),
        "negative copy offset refused")
check(b.allocate_new_buffer(8192, True) and b.capacity == 8192
      and b.cursize == 10 and bytes(b.data[:10]) == b"0123456789",
      "genuine allocate copies")

# Mutated geometry refuses before mutating.
b = buf()
b.cursize = 8192
refuses(lambda: b.append(b"ab"), "mutated cursize refused on append")
refuses(b.remaining, "mutated cursize refused on remaining")

print("%d checks pass" % CHECKS)
