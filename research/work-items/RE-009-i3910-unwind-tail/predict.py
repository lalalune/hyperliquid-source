"""Place a complete frozen set of Storage unwind records from an outside-only view."""
from collections import Counter, defaultdict
import struct

import disjoint
from disjoint import F, H, L
import fde_extents as ext
import placement
from scope import require
from constraints import Interval, aligned


def scan_outside(view, poison):
    """Parse .eh_frame anew. No outside catalogue copied from a previous parse."""
    view.fdes, view.cies, view._frames = {}, {}, {}
    sec = view.secs[F]
    data = view.data
    pos = base = sec["offset"]
    va, limit = sec["address"], base + sec["size"]
    fill = int.from_bytes(bytes([poison]) * 4, "little")
    require(data[limit - 4:limit] == bytes(4), "missing section terminator")
    limit -= 4
    while pos < limit:
        length = struct.unpack_from("<I", data, pos)[0]
        if length == fill:
            pos += 4
            continue
        body, end = pos + 8, pos + 4 + length
        require(length % 4 == 0 and body <= end <= limit, "outside record extends beyond section")
        delta = struct.unpack_from("<I", data, pos + 4)[0]
        addr = pos - base + va
        if not delta:
            cie = ext.parse_cie(data, pos, body, end, va, base)
            require(cie["va"] == addr, "common address")
            view.cies[addr] = cie
        else:
            where = addr + 4 - delta
            cie = view.cies[where]
            start, p = ext.pcrel(data, body, end, va, base)
            size, p = ext.sdata4(data, p, end)
            require(start and size >= 0 and start not in view.fdes, "outside PC")
            n, p = ext.uleb(data, p, end)
            last, table = p + n, None
            require(last <= end, "outside augmentation extent")
            if cie["lsda_encoding"] is not None:
                table, p = ext.pcrel(data, p, last, va, base)
            require(p == last, "outside augmentation size")
            view.fdes[start] = dict(start=start, end=start + size, fde=addr, cie=where, lsda=table)
        pos = end
    require(pos == limit, "unparsed section tail")


def predict(view, frames, probes):
    """No access to the intact reference, registered data, or reserved record addresses."""
    require(not set(view.fdes).intersection(frames), "unexpected selected owner")
    common, _ = placement.common(view, frames, Counter())
    groups = defaultdict(list)
    for a, frame in frames.items():
        groups[common[frame["personality"]]].append(a)
    pending = dict(probes)
    positions, tables = {}, {}
    runs, intervals, witnesses = [], [], []
    for cie, group in sorted(groups.items()):
        order = sorted(group + [a for a, r in view.fdes.items() if r["cie"] == cie])
        i = 0
        while i < len(order):
            if order[i] not in frames:
                i += 1
                continue
            j = i + 1
            while j < len(order) and order[j] in frames:
                j += 1
            require(i > 0 and j < len(order), "unbounded frame run")
            left, right, run = order[i - 1], order[j], order[i:j]
            start, size, lower = disjoint.outside(view, left)
            end, _, upper = disjoint.outside(view, right)
            ptr = start + size
            runs.append((hex(cie), hex(left), hex(right), hex(run[0]), hex(run[-1]), len(run), hex(ptr), hex(end)))
            for a in run:
                positions[a] = ptr, cie
                ptr += 16 + len(frames[a]["cfa"])
            require(ptr == end, "compiler FDE sizes do not fill interval")
            i = j
            if not lower:
                require(upper is None and not any(frames[a]["lsda"] for a in run), "missing LSDA anchor")
                continue

            low = lower + aligned(view.frame(left)["lsda"])
            require(upper and low < upper and low % 4 == upper % 4 == 0, "LSDA anchors")
            window = Interval(upper - low, [frames[a]["lsda"] for a in run])
            base = view._offset(L, low)
            require(view._offset(L, upper) == base + window.width, "table section bounds")
            observations = {}
            for p in pending.pop(run[0], []):
                require(0 <= p < window.width and p not in observations, "invalid observation")
                observations[p] = view.data[base + p]
            offsets = window.unique(observations)

            # Everything below this point audits a unique solution. Occupancy
            # never disqualifies a placement in the constraint solver.
            spans = [(off, off + aligned(table)) for off, table in zip(offsets, window.tables)]
            def outside(p):
                return all(p < x or p >= y for x, y in spans)

            require(all(outside(p) for p in observations), "probe intersects a predicted table or alignment")
            for p, val, omitted, replacement, changed in window.controls(observations):
                witnesses.append((hex(run[0]), p, hex(low + p), f"{val:02x}", omitted, f"{replacement:02x}", changed))
            intervals.append((hex(left), hex(right), hex(run[0]), hex(run[-1]), len(run), hex(low), hex(upper),
                              window.slack, window.bound, len(observations)))
            for a, offset in zip(run, offsets):
                tables[a] = low + offset, "outside observations" if observations else "packed interval"

    require(not pending and set(positions) == set(frames), "unused probes or missing frames")
    start = view.secs[H]["address"]
    pairs = {a: r["fde"] for a, r in view.fdes.items()}
    pairs.update((a, ptr) for a, (ptr, _) in positions.items())
    header = bytearray(struct.pack("<4siI", b"\x01\x1b\x03\x3b", view.secs[F]["address"] - start - 4, len(pairs)))
    records = {}
    for a, pos in sorted(pairs.items()):
        pair = struct.pack("<ii", a - start, pos - start)
        if a in frames:
            _, cie = positions[a]
            table, method = tables.get(a, (None, "packed FDE"))
            require(bool(table) == bool(frames[a]["lsda"]), "compiler LSDA presence")
            raw = placement.encode_fde(a, pos, cie, table, frames[a])
            records[a, H] = start + len(header), pair, "PC rank"
            records[a, F] = pos, raw, method
            if table:
                records[a, L] = table, frames[a]["lsda"], method
        header.extend(pair)
    require(len(header) == view.secs[H]["size"], "index extent")
    return records, bytes(header), runs, intervals, witnesses


def simultaneous(image, compiled, probes, alternative):
    initial = disjoint.project(image, compiled, 0, ())
    first = predict(initial, compiled, probes)
    records, header, _, _, _ = first
    mask = [(H, image.secs[H]["address"], len(header))]
    mask += [(".text", a, r["range"]) for a, r in compiled.items()]
    mask += [(section, at, aligned(raw) if section == L else len(raw))
             for (_, section), (at, raw, _) in records.items() if section != H]
    spans = sorted((image._offset(s, a), image._offset(s, a + n - 1) + 1) for s, a, n in mask)
    require(all(x[1] <= y[0] for x, y in zip(spans, spans[1:])), "overlapping erasures")
    for poison in (0x00, 0xcc):
        view = disjoint.project(image, compiled, poison, mask)
        scan_outside(view, poison)
        trial = predict(view, compiled, probes)
        require(trial == first, f"placement changed for fill {poison:#x}")
        require(view.fdes == initial.fdes and view.cies == initial.cies, "different outside catalogue")
        secondary = predict(view, compiled, alternative)
        require(secondary[:3] == first[:3], "different predictions with relaxed certificate")
        del view
    return first, secondary[4], sum(hi - lo for lo, hi in spans)
