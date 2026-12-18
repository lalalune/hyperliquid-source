"""Check whether the observed six-byte text shift also explains unwind sites."""
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import unwind_compare_115 as uw

VA = 0x3d4e560


def frame(path):
    obj = uw.Object((Path(path)/"fill.o").read_bytes())
    (_, section, offset, size), = [row for row in obj.functions() if "accumulate" in row[0]]
    uw.require(size == 921, "compiled size")
    return obj.frame(section, offset)


def check_sites(a, b):
    uw.require(len(a) == len(b) == 13, "site count")
    for (start, size, pad, action), row in zip(a, b, strict=True):
        moved = (start+6 if start else 0, size if start else size+6, pad+6 if pad else 0, action)
        uw.require(row == moved, "site displacement")


def main():
    src, repeat = map(frame, sys.argv[1:])
    uw.require(src == repeat, "repeat object")
    node = uw.load_target()
    dst = node.frame(VA)
    print("unwind", uw.SHA256, hex(dst["fde"]), hex(dst["lsda_va"]))
    for key in ("cie", "personality", "types", "filters"):
        uw.require(src[key] == dst[key], key)
        print(key, src[key])
    for key in ("cfa", "lsda"):
        print(key, "object", src[key].hex(), "target", dst[key].hex())
    a, b = src["cfa"], dst["cfa"]
    # DW_CFA_advance_loc2. The move from after sub rsp to after add rsp
    # crosses the observed text difference, before the first nonzero landing pad.
    at = a.index(bytes.fromhex("030802"))
    uw.require(b[at:at+3] == bytes.fromhex("030e02") and a[:at] == b[:at]
               and a[at+3:] == b[at+3:]+bytes(4), "CFA program")
    print("advance_loc2", at, 520, 526, "four extra object DW_CFA_nop")
    x, y = src["sites"], dst["sites"]
    print(x, y)
    check_sites(x, y)
    count = 0
    for i in range(len(y)):
        for j in range(4):
            bad = list(y)
            row = list(y[i])
            row[j] ^= 1
            bad[i] = tuple(row)
            try:
                check_sites(x, bad)
            except ValueError:
                count += 1
                continue
            raise ValueError("accepted mutated site")
    print("rejected", count, "single site field changes")


if __name__ == "__main__":
    main()
