"""Reconstruct the still-unregistered unwind records using only adjacent owners."""
from bisect import bisect_left
import struct

from export import ROWS, require, unique
from unwind_compare_115 import blank_personality, trimmed

# Left/right are other function entry points. The first group has three
# adjacent path-specialization FDEs, of which only the third is proposed.
GROUPS = [
    (0x2455C00, (0, 1, 2), 0x2456310),
    (0x1696070, (7,), 0x16961B0),
    (0x457CF60, (13,), 0x457D810),
    (0x26E17F0, (15,), 0x26E32C0),
    (0x267FB40, (17,), 0x267FFD0),
    (0x57C3760, (22,), 0x57C3C90),
    (0x1696010, (23,), 0x1696030),
    (0x169AF30, (24,), 0x169B470),
]


def unhex(frame):
    data = dict(frame)
    for key in ("cie", "lsda", "cfa"):
        if isinstance(data[key], str):
            data[key] = bytes.fromhex(data[key])
    if data["types"] is not None:
        data["types"] = tuple(data["types"])
        data["filters"] = {int(k): tuple(v) for k, v in data["filters"].items()}
        data["sites"] = [tuple(v) for v in data["sites"]]
    return data


def render(image, compiler):
    subjects = {row["start"] for row in ROWS}
    visible = {a: f for a, f in image.fdes.items() if a not in subjects}
    order = sorted(set(visible) | subjects)
    hdr = image.secs[".eh_frame_hdr"]
    require(image.data[hdr["offset"]:hdr["offset"] + 4] == bytes([1, 27, 3, 59]), "header format")
    base = hdr["address"]
    pieces = []
    for left, indices, right in GROUPS:
        i = indices[-1]
        frames = [unhex(compiler["functions"][k]["frame"]) for k in indices]
        frame = frames[-1]
        a, b = visible[left], visible[right]
        cie = a["cie"]
        require(cie == b["cie"], "shared CIE")
        # Compiler record widths and the predecessor's end set this FDE
        # address. The next disjoint FDE fixes any final alignment padding.
        fde = a["fde"] + len(image._record_bytes(a["fde"])) + sum(16 + len(f["cfa"]) for f in frames[:-1])
        cfa = trimmed(frame["cfa"])
        pad = b["fde"] - fde - 16 - len(cfa)
        require(pad in (0, 4), "FDE gap inconsistent with alignment")
        cfa = bytearray(cfa + bytes(pad))
        start = ROWS[i]["start"]
        require(start + frame["range"] == ROWS[i]["end"], "compiler range")
        meta = dict(index=i, start=start, left_owner=left, right_owner=right,
                    intervening=[ROWS[k]["start"] for k in indices[:-1]], padding=pad)
        index = bisect_left(order, start)
        h = struct.pack("<ii", start - base, fde - base)
        pieces.append((meta, ".eh_frame_hdr", base + 12 + 8 * index, h))
        shared = bytearray(frame["cie"])
        if frame["lsda"] is not None:
            require(frame["types"] == () and cfa[:5] == bytes([4, 0, 0, 0, 0]), "cleanup-only LSDA")
            require(frame["personality"] == "rust_eh_personality", "Rust personality")
            slot = unique((x for x, name in image.slots.items() if name == frame["personality"]), "Rust slot")
            _, off = blank_personality(shared, "zPLR")
            struct.pack_into("<i", shared, off, slot - cie - off)
            # Rust exception tables here are aligned to four. Work backwards
            # from the next live owner's pointer. Do not consume the missing
            # FDE's LSDA field or count intervening bytes as recovered.
            table = frame["lsda"]
            lsda = b["lsda"] - ((len(table) + 3) & ~3)
            require(a["lsda"] < lsda < b["lsda"] and lsda % 4 == 0, "LSDA location")
            pieces.append((meta, ".gcc_except_table", lsda, table))
            struct.pack_into("<i", cfa, 1, lsda - fde - 17)
        else:
            require(cfa[0] == 0 and frame["personality"] is None, "non-augmented frame")
        require(shared == image._record_bytes(cie), "shared CIE disagreement")
        data = struct.pack("<IIiI", 12 + len(cfa), fde + 4 - cie, start - fde - 8, frame["range"]) + cfa
        pieces.append((meta, ".eh_frame", fde, data))
    return pieces
