"""Compare the CIE, call frame program and LSDA of accumulate with #115."""
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import unwind_compare_115 as uw

VA = 0x3d4e560


def frame(path):
    obj = uw.Object((Path(path)/"fill.o").read_bytes())
    (_, section, offset, size), = [row for row in obj.functions() if "accumulate" in row[0]]
    uw.require(size == 927, "compiled size")
    return obj.frame(section, offset)


def main():
    src, repeat = map(frame, sys.argv[1:])
    uw.require(src == repeat, "repeat object")
    node = uw.load_target()
    dst = node.frame(VA)
    print("unwind", uw.SHA256, hex(dst["fde"]), hex(dst["lsda_va"]))
    # An object's last FDE is padded to eight bytes, giving up to four extra DW_CFA_nop.
    uw.require(uw.cause(src, dst) in ("equal", "padding"), "unwind records differ")
    print("cause", uw.cause(src, dst))
    dst = dict(dst, cfa=uw.trimmed(dst["cfa"]))
    src = dict(src, cfa=uw.trimmed(src["cfa"]))
    uw.require(uw.cause(src, dst) == "equal", "trimmed records")
    for key in ("cie", "personality", "types", "filters", "cfa", "lsda"):
        print(key, src[key])
    x, y = src["sites"], dst["sites"]
    uw.require(x == y and len(y) == 13, "sites")
    count = 0
    for key in ("cfa", "lsda"):
        for at in range(8*len(dst[key])):
            bad = bytearray(dst[key])
            bad[at//8] ^= 1 << at % 8
            uw.require(uw.differences(src, dict(dst, **{key: bytes(bad)})) == [key], "accepted a flipped bit")
            count += 1
    print("sites equal", len(y), "rejected", count, "single-bit changes")


if __name__ == "__main__":
    main()
