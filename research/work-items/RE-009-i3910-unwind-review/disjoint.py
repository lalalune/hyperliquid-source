"""Predict a stricter subset with no proposed metadata consulted during placement."""
from collections import defaultdict
import copy
import struct

import placement
from scope import require
import unwind_compare_115 as elf

H, F, L = ".eh_frame_hdr", ".eh_frame", ".gcc_except_table"


def project(image, frames, poison, mask):
    """Only the outside catalogue is available. Discard every parsed Storage FDE."""
    view = copy.copy(image)
    view.fdes = {a: r for a, r in image.fdes.items() if a not in frames}
    view._frames = {}
    if mask:
        view.data = bytearray(image.data)
        for section, at, length in mask:
            off = image._offset(section, at)
            view.data[off:off + length] = bytes([poison]) * length
    return view


def outside(view, start):
    """Recheck the disjoint FDE address, start, CIE, range and optional LSDA pointer."""
    r = view.fdes[start]
    pos = r["fde"]
    data = view._record_bytes(pos)
    length, delta, pc, extent = struct.unpack_from("<IIiI", data)
    require(length + 4 == len(data) and pos + 4 - delta == r["cie"] and pos + 8 + pc == start
            and start + extent == r["end"], "outside FDE")
    if r["lsda"] is not None:
        require(data[16] == 4 and pos + 17 + struct.unpack_from("<i", data, 17)[0] == r["lsda"],
                "outside LSDA")
    return pos, len(data), r["lsda"]


def fully_registered(present, addr, size):
    covered = sum(i in present for i in range(addr, addr + size))
    require(covered in (0, size), f"fragmented prior metadata at {addr:#x}")
    return covered == size


def predict(image, frames, present, poison=0, mask=()):
    """Never consume a proposed entry to decide where another entry goes."""
    view = project(image, frames, poison, mask)
    common, _ = placement.common(view, frames, defaultdict(int))
    groups = defaultdict(list)
    for a, frame in frames.items():
        groups[common[frame["personality"]]].append(a)
    positions, tables, held, observations = {}, {}, set(), []

    def observe(section, at, n, purpose):
        lo = view._offset(section, at)
        require(view._offset(section, at + n - 1) == lo + n - 1, "witness extent")
        observations.append((section, at, n, purpose))
        return view.data[lo:lo + n]

    def table_length(va):
        return placement.align4(len(frames[va]["lsda"]))

    def resolve(run, low, high):
        if not run:
            return
        required = sum(table_length(a) for a in run)
        require(high >= low + required and low % 4 == high % 4 == 0, "invalid exception interval")
        if high == low + required:
            # Packed interval. No table contents, pointers or marker scans.
            for a in run:
                tables[a] = low, "packed"
                low += table_length(a)
            return
        # Split intervals with unrelated input sections. A previously registered
        # frame is a free anchor. Otherwise retain the middle FDE as evidence.
        known = [i for i, a in enumerate(run) if fully_registered(present, *positions[a][:2])]
        i = min(known, key=lambda j: abs(2 * j + 1 - len(run))) if known else len(run) // 2
        va = run[i]
        pos, length, _ = positions[va]
        if len(run) == 1 and not known and len(frames[va]["lsda"]) < length:
            # Only this one in-scope table is between the two resolved anchors.
            # Reserve that entire LSDA. Its unambiguous location may determine
            # the FDE's pointer. No byte of the FDE is inspected.
            held.add((va, L))
            buf = observe(L, low, high - low, "isolated LSDA " + hex(va))
            p, hits = 0, []
            while p < len(buf):
                decoded = elf.parse_lsda(buf, p, len(buf), lambda *_: None)
                n = len(decoded["raw"])
                if buf[p:p + n] == frames[va]["lsda"]:
                    hits.append(low + p)
                p += placement.align4(n)
            require(p == len(buf) and len(hits) == 1, "ambiguous isolated table")
            tables[va] = hits[0], "isolated LSDA"
            return
        held.add((va, F))
        name = "registered FDE" if known else "reserved FDE"
        rel = observe(F, pos + 17, 4, name + " " + hex(va))
        addr = pos + 17 + struct.unpack("<i", rel)[0]
        require(low <= addr and addr % 4 == 0 and addr + table_length(va) <= high, "FDE anchor bounds")
        tables[va] = addr, name
        resolve(run[:i], low, addr)
        resolve(run[i + 1:], addr + table_length(va), high)

    for cie, group in groups.items():
        order = sorted(group + [a for a, r in view.fdes.items() if r["cie"] == cie])
        i = 0
        while i < len(order):
            if order[i] not in frames:
                i += 1
                continue
            j = i + 1
            while j < len(order) and order[j] in frames:
                j += 1
            require(i > 0 and j < len(order), "unbounded FDE interval")
            left, right, run = order[i - 1], order[j], order[i:j]
            start, size, lower = outside(view, left)
            end, _, upper = outside(view, right)
            ptr = start + size
            for a in run:
                n = 16 + len(frames[a]["cfa"])
                positions[a] = ptr, n, cie
                ptr += n
            require(ptr == end, "packed FDEs")
            if lower:
                prev = view.frame(left)["lsda"]
                resolve(run, lower + placement.align4(len(prev)), upper)
            i = j

    # Rebuild search positions from actual outside starts and all compiler
    # starts, not from a pre-existing index number or a reference FDE address.
    hdr = view.secs[H]["address"]
    choices, reserved, allocated, used = {}, {}, {}, set()
    for index, va in enumerate(sorted(set(view.fdes) | set(frames))):
        if va not in frames:
            continue
        pos, size, cie = positions[va]
        table, method = tables.get(va, (None, "no LSDA"))
        frame = frames[va]
        require(bool(table) == bool(frame["lsda"]), "missing exception placement")
        encoded = placement.encode_fde(va, pos, cie, table, frame)
        entries = [(H, hdr + 12 + 8 * index, struct.pack("<ii", va - hdr, pos - hdr), "PC rank"),
                   (F, pos, encoded, method)]
        if table:
            entries.append((L, table, frame["lsda"], method))
        for section, addr, raw, how in entries:
            key = va, section
            result = addr, raw, how
            if fully_registered(present, addr, len(raw)):
                allocated[key] = result
            elif key in held:
                reserved[key] = result
            else:
                choices[key] = result
                region = set(range(addr, addr + len(raw)))
                require(not used.intersection(region), "overlapping proposals")
                used.update(region)
    for _, addr, size, _ in observations:
        require(not used.intersection(range(addr, addr + size)), "proposed metadata consulted during placement")
    return choices, reserved, allocated, observations


def prove(image, frames, present):
    first = predict(image, frames, present)
    mask = [(name, at, len(raw)) for (_, name), (at, raw, _) in first[0].items()]
    require(mask, "no proposed entries")
    for poison in (0x00, 0xcc):
        trial = predict(image, frames, present, poison, mask)
        require(trial == first, f"metadata prediction depends on erased bytes ({poison:#04x})")
    return first
