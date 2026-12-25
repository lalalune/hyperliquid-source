#!/usr/bin/env python3
"""Place the three uncovered FDEs, associated LSDAs and search entries."""
import argparse
from bisect import bisect_left
from copy import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys

from capture import HERE, WORK, sha, sources
from replay import KEY, SHA, canonical

REQUEST = {0x2823df0: "into", 0x51c3190: "current", 0x59cff90: "into"}


def align(n):
    return (n+3) & ~3


def poison(im, held, fill):
    # Use the original index only to withhold all 44 rows at the same time.
    masked = copy(im)
    masked._frames = {}
    masked.fdes = {k: v for k, v in im.fdes.items() if k not in held}
    masked.data = bytearray(im.data)
    base = im.secs[".eh_frame_hdr"]["address"]
    full = sorted(im.fdes)

    def hide(section, va, length):
        start = im._offset(section, va)
        masked.data[start:start+length] = bytes([fill]) * length

    for pc, size in held.items():
        f = im.fdes[pc]
        hide(".text", pc, size)
        hide(".eh_frame_hdr", base+12+8*bisect_left(full, pc), 8)
        hide(".eh_frame", f["fde"], len(im._record_bytes(f["fde"])))
        if f["lsda"]:
            hide(".gcc_except_table", f["lsda"], align(len(im.frame(pc)["lsda"])))
    return masked


def plan(im, held, templates, hub, checks):
    from byte_progress import require
    from unwind_compare_115 import trimmed
    common, _ = hub.dynamic(im)
    full = sorted(set(im.fdes) | set(held))
    require(len(held) == 44 and not (set(held) & set(im.fdes)), "held set")
    base = im.secs[".eh_frame_hdr"]["address"]
    ver, count = struct.unpack("<4s4xI", hub.read(im, ".eh_frame_hdr", base, 12))
    require(ver == b"\x01\x1b\x03\x3b" and count == len(full), "search table")
    outputs, pairs = [], []

    def bracket(left, right, n, m):
        fde = left["fde"] + len(im._record_bytes(left["fde"]))
        lsda = left["lsda"] + align(len(im.frame(left["start"])["lsda"]))
        require(fde+n == right["fde"] and lsda+m == right["lsda"], "gap mismatch")
        return fde, lsda

    for pc, role in REQUEST.items():
        row = templates[role]
        require(len(bytes.fromhex(row["raw"])) == held[pc], "source extent")
        c = bytearray.fromhex(row["cie"])
        # RELA for zPLR CIE, indirect PC-relative personality.
        require(c[9:14] == b"zPLR\0" and c[18:23] == b"\x9b"+bytes(4), "CIE shape")
        cie_matches = []
        for a in im.cies:
            struct.pack_into("<i", c, 19, common[row["personality"]] - (a+19))
            if c == im._record_bytes(a):
                cie_matches.append(a)
        cie, = cie_matches
        group = sorted(k for k, f in im.fdes.items() if f["cie"] == cie and f["lsda"])
        i = bisect_left(group, pc)
        left, right = [im.fdes[group[k]] for k in (i-1, i)]
        require(left["start"] < pc < right["start"], "CIE cohort")
        cfa = trimmed(bytes.fromhex(row["cfa"]))
        require(cfa[:5] == b"\x04"+bytes(4), "LSDA entry")
        data = bytes.fromhex(row["lsda"])
        padded = data.ljust(align(len(data)), b"\x00")
        length = len(cfa)+16
        fde, lsda = bracket(left, right, length, len(padded))
        for key in ("fde", "lsda"):
            try:
                bracket(left, {**right, key: right[key]+4}, length, len(padded))
            except ValueError as err:
                require(str(err) == "gap mismatch", "unexpected shift failure")
                checks.append(dict(pc=pc, shifted=key, amount=4))
            else:
                raise ValueError("moved right gap accepted")
        frame = bytearray(struct.pack("<IIiI", length-4, fde+4-cie, pc-fde-8, held[pc]) + cfa)
        struct.pack_into("<i", frame, 17, lsda-fde-17)
        hdr = base+12+8*bisect_left(full, pc)
        search = struct.pack("<ii", pc-base, fde-base)
        pairs.append(dict(pc=pc, role=role, left=left, right=right, cie=cie, decoded_lsda=len(data),
                          aligned_lsda=len(padded), header_rank=bisect_left(full, pc)))
        for key, section, addr, src in (("fde", ".eh_frame", fde, frame), ("lsda", ".gcc_except_table", lsda, padded),
                                       ("header", ".eh_frame_hdr", hdr, search)):
            outputs.append((pc, key, section, addr, bytes(src)))
    return outputs, pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    sys.path.insert(0, str(root / "tools"))
    from unwind_compare_115 import Image
    from byte_progress import require
    spec = importlib.util.spec_from_file_location("hub", root / WORK / "RE-009-i3910-hub-link/replay.py")
    hub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hub)
    target = (root / "artifacts/node/115/hl-node").read_bytes()
    require(sha(target) == SHA, "target digest")
    im = Image(target)
    lib = json.loads((HERE / "compiler.json").read_bytes())
    require(lib["sources"] == sources(root), "source digests")
    held = {int(k, 0): v for k, v in json.loads((HERE / "subjects.json").read_bytes()).items()}
    first, second = [], []
    data, paired = plan(poison(im, held, 0x55), held, lib["bodies"], hub, first)
    require((data, paired) == plan(poison(im, held, 0xcc), held, lib["bodies"], hub, second)
            and first == second, "poison dependence")
    blob, records = bytearray(), []
    flips = 0
    for pc, key, section, addr, src in data:
        measured = hub.read(im, section, addr, len(src))
        require(src == measured, f"raw metadata mismatch {pc:#x} {key}")
        for i in range(len(src)):
            bad = bytearray(src)
            bad[i] ^= 1
            require(bad != measured, "bit flip passed")
            flips += 1
        records.append(dict(pc=pc, kind=key, section=section, address=addr, length=len(src),
                            source_offset=len(blob), source_body_sha256=sha(src), target_body_sha256=sha(measured),
                            raw_equal=True, relocations=[]))
        blob += src
    report = dict(target_sha256=SHA, work_item=KEY, pairs=paired, data=records, frames_sha256=sha(blob),
                  shifted_gaps_rejected=first, single_bit_mutations_rejected=flips)
    print("unwind", len(records), "raw intervals", len(blob), "equal bytes", flips,
          "bit flips rejected", len(first), "gap shifts rejected")
    for name, content in (("frames.bin", blob), ("metadata.json", canonical(report))):
        if args.write:
            (HERE / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "changed output "+name)
        print(name, len(content), sha(content))


if __name__ == "__main__":
    main()
