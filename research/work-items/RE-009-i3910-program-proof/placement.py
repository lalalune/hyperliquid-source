"""Link the PROGRAM initializer and same-unit Rust I/O drop glue from external witnesses."""
from bisect import bisect_left
import copy
import struct

from capture import one, require
from bindings import PC, blob, consumers, diagnostics, dynamic, elf, symbols

H, F, L = ".eh_frame_hdr", ".eh_frame", ".gcc_except_table"


def bind(row, start, targets):
    """Only zero-initialized compiler fields can change."""
    out = bytearray.fromhex(row["raw"])
    previous, records = 0, []
    for p, kind, add, name in row["fields"]:
        require(previous <= p and p + 4 <= len(out) and out[p:p + 4] == bytes(4)
                and add == -4 and name in targets, "bad call source")
        indirect = kind == 9 and out[p - 2:p] in (b"\xff\x15", b"\xff\x25")
        direct = kind == 4 and out[p - 1] == 0xe8
        require(indirect or direct, "unsupported instruction shape")
        dest = targets[name]
        value = dest + add - start - p
        struct.pack_into("<i", out, p, value)
        records.append((hex(start), p, kind, add, name, hex(dest), value, out[p:p + 4].hex()))
        previous = p + 4
    return bytes(out), records


def common(view, source, targets):
    """Outside-owner Rust CIE and dynamic personality slot."""
    cell = targets["rust_eh_personality"]
    active = {r["cie"] for r in view.fdes.values()}
    cie = one(a for a in active if view.cies[a]["augmentation"] == "zPLR"
              and view.cies[a]["personality_slot"] == cell)
    initial = bytes.fromhex(source["callback"]["cie"])
    require(source["callback"]["cie"] == source["destructor"]["cie"] and initial[19:23] == bytes(4),
            "unplaced common record")
    placed = initial[:19] + struct.pack("<i", cell - cie - 19) + initial[23:]
    require(placed == view._record_bytes(cie), "linked common record")
    return cie


def unwind(view, selected, cie, label, row, start, code):
    """The preceding and following outside owners bound both placements."""
    order = sorted(a for a, r in view.fdes.items() if r["cie"] == cie)
    k = bisect_left(order, start)
    left, right = order[k - 1:k + 1]
    require(left < start < right and sum(left < va < right for va in selected) == 1, "outside owner bounds")
    before, after = view.frame(left), view.frame(right)
    pos = before["fde"] + len(view._record_bytes(before["fde"]))
    fde = bytearray.fromhex(row["fde"])
    size, delta, pc, count, aug, table = struct.unpack_from("<IIiIBi", fde)
    require(size + 4 == len(fde) and delta == row["fde_offset"] + 4 - row["cie_offset"]
            and (pc, count, aug, table) == (0, len(code), 4, 0), "object FDE")
    require(pos + len(fde) == after["fde"], "FDE padding differs")
    low = before["lsda_va"] + ((len(before["lsda"]) + 3) & ~3)
    data = bytes.fromhex(row["lsda"])
    decoded = elf.parse_lsda(data, 0, len(data), lambda *_: None)
    raw = decoded["raw"]
    require(not decoded["types"] and not decoded["filters"] and raw == data[:len(raw)]
            and len(data) == (len(raw) + 3) & ~3 and not any(data[len(raw):]), "unexpected LSDA fields")
    require(low + len(data) == after["lsda_va"], "LSDA padding differs")
    struct.pack_into("<Ii", fde, 4, pos + 4 - cie, start - pos - 8)
    struct.pack_into("<i", fde, 17, low - pos - 17)
    base = view.secs[H]["address"]
    order = sorted(set(view.fdes) | set(selected))
    index = bisect_left(order, start)
    hdr = base + 12 + 8 * index
    pair = struct.pack("<ii", start - base, pos - base)
    pieces = {H: (hdr, pair), F: (pos, bytes(fde)), L: (low, data), ".text": (start, code)}
    proof = dict(artifact=label, start=hex(start), index=index, left=hex(left), right=hex(right),
                 cie=hex(cie), fde=hex(pos), fde_size=len(fde), lsda=hex(low), semantic=len(raw),
                 sites=decoded["sites"])
    return pieces, proof


def initializer(row, callback, location, relative, base):
    """Predict the file-backed cell and one complete dynamic relocation."""
    require(row["edge"] == [0, 1, 0, ".text." + callback["name"]], "compiler callback relation")
    raw = bytes.fromhex(row["raw"])
    require(raw == struct.pack("<QQQII", 0, 0, 0, 3, 0), "unexpected initial state")
    i = max((slot, i) for i, slot, _ in relative if slot < location)[1]
    j = min((slot, i) for i, slot, _ in relative if slot >= location + len(raw))[1]
    require(i + 2 == j, "unbounded PROGRAM relocation")
    return {".data": (location, raw), ".rela.dyn": (base + 24 * (i + 1), struct.pack("<QQq", location, 8, PC))}


def solve(view, source, drop):
    helpers, library = symbols(view, source)
    destructor, callers = diagnostics(view)
    require(destructor == drop and not {PC, drop}.intersection(view.fdes), "projection")
    targets, rels, slots = dynamic(view, helpers)
    once = one(at for name, at in targets.items() if name.endswith("5futexNtB5_4Once4call"))
    cell, users = consumers(view, once)
    ref = ".text." + source["destructor"]["name"]
    require("42drop_in_place$LT$std..io..error..Error$GT$" in ref, "local destructor type")
    targets[ref] = destructor
    cie = common(view, source, targets)
    emitted, calls, frames = {}, [], []
    for label, start in (("callback", PC), ("destructor", destructor)):
        obj = source[label]
        code, fields = bind(obj, start, targets)
        require(len(fields) == (10 if label == "callback" else 5), "call count")
        records, frame = unwind(view, (PC, destructor), cie, label, obj, start, code)
        emitted[label] = records
        frames.append(frame)
        calls.extend(fields)
    emitted["cell"] = initializer(source["cell"], source["callback"], cell, rels, view.secs[".rela.dyn"]["address"])
    return emitted, dict(helpers=library, slots=slots, caller_sites=callers, consumers=users, frames=frames, fields=calls)


def project(image, drop, erase=None, fill=0):
    view = copy.copy(image)
    view.fdes = {a: r for a, r in image.fdes.items() if a not in (PC, drop)}
    view._frames = {}
    view.slots = {a: name for a, name in image.slots.items() if name != hex(PC)}
    if erase:
        view.data = bytearray(image.data)
        for records in erase.values():
            for sec, (at, data) in records.items():
                p = view._offset(sec, at)
                view.data[p:p + len(data)] = bytes([fill]) * len(data)
    return view


def predict(image, source):
    drop, _ = diagnostics(image)
    first = solve(project(image, drop), source, drop)
    pieces, _ = first
    intervals = sorted((at, at + len(raw)) for records in pieces.values() for at, raw in records.values())
    require(all(end <= lo for (_, end), (lo, _) in zip(intervals, intervals[1:])), "overlapping predictions")
    for poison in (0x00, 0xcc):
        view = project(image, drop, pieces, poison)
        require(solve(view, source, drop) == first, "target dependence under simultaneous erasure")
        del view
    return first
