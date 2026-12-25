"""Place only the compiler fields using outside FDEs, the personality slot and table order."""
from collections import defaultdict
import struct

from archives import read
from scope import WI, require, sha
import unwind_compare_115 as elf


def part(image, name):
    h = image.secs[name]
    return h["address"], image.data[h["offset"]:h["offset"] + h["size"]]


def personality(image):
    """Recover the unique DW.ref cell by following its dynamic RELATIVE relocation."""
    va, size = 0x5cad7b0, 1439
    export = read(WI / "RE-002-node115-std-vtable-link/linked-code.bin")[4788:4788 + size]
    require(sha(export) == "fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677"
            and export == image.body(va, size), "Rust personality implementation")
    _, dyn = part(image, ".rela.dyn")
    slots = [a for a, info, add in struct.iter_unpack("<QQq", dyn) if (info, add) == (8, va)]
    require(len(slots) == 1 and image.slots[slots[0]] == "rust_eh_personality", "ambiguous Rust personality")
    start, data = part(image, ".data")
    p = slots[0] - start
    require(0 <= p <= len(data) - 8 and data[p:p + 8] == bytes(8), "personality cell")
    return slots[0]


def common(image, frames, counts):
    """Select shared CIEs from outside owners. Require the entire encoded Rust CIE."""
    slot = personality(image)
    outside = {f["cie"] for a, f in image.fdes.items() if a not in frames}
    mapping, templates = {}, {}
    for aug, name, cell in [("zR", None, None), ("zPLR", "rust_eh_personality", slot)]:
        matches = [a for a in outside if image.cies[a]["augmentation"] == aug and
                   image.cies[a]["personality_slot"] == cell]
        require(len(matches) == 1, "ambiguous outside CIE")
        va, = matches
        c = image.cies[va]
        require((c["fde_encoding"], c["lsda_encoding"], c["code_align"], c["data_align"]) ==
                (27, 27 if cell else None, 1, -8), "CIE interpretation")
        # Require a single common input, including all DW_CFA initial instructions and padding.
        inputs = {r["cie"] for r in frames.values() if r["personality"] == name}
        require(len(inputs) == 1, "compiler CIE disagreement")
        data, = inputs
        unplaced, field = elf.blank_personality(data, aug)
        require(data == unplaced and data[9:10 + len(aug)] == aug.encode() + b"\0", "CIE form")
        linked = bytearray(data)
        if cell:
            struct.pack_into("<i", linked, field, cell - va - field)
        require(linked == image._record_bytes(va), "placed CIE")
        mapping[name] = va
        templates[va] = bytes(linked)
        counts["common_bytes"] += len(linked)
    return mapping, templates


def unique_path(needed, available):
    """Earliest and latest subsequence matches must agree at every position."""
    def first(request, seq):
        hit, p = [], 0
        for r in request:
            while p < len(seq) and seq[p] != r:
                p += 1
            require(p < len(seq), "missing exception table")
            hit.append(p)
            p += 1
        return hit

    early = first(needed, available)
    late = [len(available) - 1 - p for p in reversed(first(needed[::-1], available[::-1]))]
    require(early == late, "ambiguous exception order")
    return early


def align4(size):
    return (size + 3) & ~3


def tables(image, before, after, run, frames, counts):
    """Use only the LSDA addresses of the bracketing non-Storage owners."""
    left, right = image.frame(before), image.frame(after)
    base, buf = part(image, ".gcc_except_table")
    at = left["lsda_va"] + align4(len(left["lsda"])) - base
    end = right["lsda_va"] - base
    require(0 <= at < end < len(buf) and at % 4 == end % 4 == 0, "exception anchors")
    options, addresses = [], []
    while at < end:
        # Retain the actual bytes including any type fields. The candidate side
        # only accepts null type entries. Unrelated tables can have other types.
        parsed = elf.parse_lsda(buf, at, end, lambda *_: None)
        length = len(parsed["raw"])
        require(length > 0, "empty exception entry")
        options.append(buf[at:at + length])
        addresses.append(base + at)
        at += align4(length)
    require(at == end, "exception ordering")
    wanted = [frames[a]["lsda"] for a in run]
    hits = unique_path(wanted, options)
    counts["exception_runs"] += 1
    counts["intervening_tables"] += len(options) - len(run)
    result = {}
    for va, ix, table in zip(run, hits, wanted):
        addr = addresses[ix]
        pad = align4(len(table)) - len(table)
        require(buf[addr - base:addr - base + len(table) + pad] == table + bytes(pad), "exception alignment")
        counts["unique_in_interval"] += options.count(table) == 1
        counts["exception_align_bytes"] += pad
        result[va] = (addr, ix + 1, len(options))
    return result


def encode_fde(start, va, cie, table, frame):
    tail = bytearray(frame["cfa"])
    require(tail[:5] == b"\x04" + bytes(4) if table else tail[:1] == b"\x00", "unplaced augmentation")
    if table:
        struct.pack_into("<i", tail, 1, table - va - 17)
    return struct.pack("<IIiI", len(tail) + 12, va + 4 - cie, start - va - 8, frame["range"]) + tail


def reconstruct(image, frames, counts):
    """Sort inputs by start inside each CIE. Never read an in-scope FDE to assign its position."""
    cies, templates = common(image, frames, counts)
    allocations = defaultdict(list)
    for a, r in frames.items():
        allocations[cies[r["personality"]]].append(a)
    predicted = {}
    for cie, starts in allocations.items():
        by_start = sorted(starts + [a for a, f in image.fdes.items() if a not in frames and f["cie"] == cie])
        i = 0
        while i < len(by_start):
            if by_start[i] not in frames:
                i += 1
                continue
            j = i + 1
            while j < len(by_start) and by_start[j] in frames:
                j += 1
            require(i > 0 and j < len(by_start), "missing outside FDE")
            before, after, run = by_start[i - 1], by_start[j], by_start[i:j]
            prev = image.fdes[before]["fde"]
            at = prev + len(image._record_bytes(prev))
            locations = tables(image, before, after, run, frames, counts) if frames[run[0]]["lsda"] else {}
            for a in run:
                table, nth, total = locations.get(a, (None, 0, 0))
                frame = frames[a]
                encoded = encode_fde(a, at, cie, table, frame)
                predicted[a] = dict(fde=at, cie=cie, lsda=table, left=before, right=after,
                                    rank=nth, choices=total, encoded=encoded, common=templates[cie])
                at += len(encoded)
            require(at == image.fdes[after]["fde"], "outside FDE anchor")
            counts["frame_runs"] += 1
            i = j
    require(set(predicted) == set(frames), "frame coverage")
    return predicted


def index(image, predicted, counts):
    """Regenerate the complete signed-offset search index, replacing every Storage pointer."""
    start, raw = part(image, ".eh_frame_hdr")
    pairs = {a: f["fde"] for a, f in image.fdes.items() if a not in predicted}
    pairs.update((a, r["fde"]) for a, r in predicted.items())
    require(len(pairs) == 135313, "FDE count")
    buf = bytearray(struct.pack("<4siI", b"\x01\x1b\x03\x3b",
                                image.secs[".eh_frame"]["address"] - start - 4, len(pairs)))
    for a, pos in sorted(pairs.items()):
        if a in predicted:
            predicted[a]["index"] = (len(buf) - 12) // 8
        buf.extend(struct.pack("<ii", a - start, pos - start))
    require(bytes(buf) == raw, ".eh_frame_hdr index")
    counts["header_entries"] = len(pairs)
    counts["header_bytes"] = len(buf)
    return bytes(buf)
