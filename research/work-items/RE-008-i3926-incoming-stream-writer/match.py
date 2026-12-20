"""Bind incoming stream reports to the full row, socket element and timed write."""
import csv
from functools import lru_cache
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent


def load(key, path):
    spec = importlib.util.spec_from_file_location(key, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Use private instances of the preceding writer and socket checkers.
p = load("rpc_positions", "RE-008-i3926-rpc-statistics-writer/proof.py")
socket = load("stream_element", "RE-008-node115-stream-socket-element/census.py")
r, elf, require = p.prior, p.elf, p.require
socket.cert = sys.modules["compare"]
socket.md = r.md

ROW, CLOCK, HEX = 0x50E5AE0, 0x4E3EED0, 0x64E4D08
# RE-008-node115-stream-json-row/check.py lists the target's 27 operands.
# Use the licensed impl-serde formatter behind the observed GOT slot.
p.GOALS[ROW] = [
    0x64DF480, r.STAMP, r.FREE, r.ESC, HEX, r.ESC, socket.ENTRY, r.FREE, r.DROP, r.FREE, p.LINE
] + [r.RES]*7 + [r.MSG, 0x64A1F00, r.PANIC, r.RES, r.RES, 0x14CAC50, 0x64DF498, r.FREE, r.RESUME]
p.GOALS[CLOCK] = [ROW if d == p.ROW else d for d in p.GOALS[p.CLOCK]]
p.GOT[HEX] = (0x2EABB50, "serialize10to_hex_raw")
p.DIRECT.update({ROW: "records3put", socket.ENTRY: "17serialize_element"})


def callers():
    for start, site, dest in ((0x5A77350, 0x5A777DC, CLOCK), (CLOCK, 0x4E3F05D, ROW),
                              (ROW, 0x50E5CDF, socket.ENTRY), (ROW, 0x50E5DE3, p.LINE)):
        ins = {start+i.address: i for i in r.decode(r.body(start))}
        call = ins[site]
        require(call.bytes[0] == 0xE8 and r.destination(call.bytes, site, 1) == dest, "stream edge")
        print("edge", hex(start), hex(site), call.bytes.hex(), hex(dest))
    ptr = r.destination(r.read(0x5A777AE, 7), 0x5A777AE, 3)
    require(r.read(ptr, 19) == b"Incoming tcp stream", "producer label")
    for slot, (dst, _) in socket.SLOTS.items():
        require(r.dyn[slot] == dst, "socket slot")
    for site, name in ((r.COPY, "memcpy"), (r.RESUME, "_Unwind_Resume")):
        p.import_at(target(), site, name)


@lru_cache(maxsize=1)
def target():
    return elf.Image(r.raw, elf.TARGET_NAMES)


def locate(folder, fragment):
    paths = list(folder.glob("hl.node.*.o"))
    require(len(paths) == 1, "one node unit")
    obj, funcs = r.functions(folder)
    caller, = [n for n in funcs if fragment in n]
    key, = [p.symbol(n) for _, n in r.relocations(obj, funcs[caller]) if "records3put" in n]
    return obj, funcs, key


def socket_check(folder, name, node, local, linked):
    # This verifier also checks both address-family Display adapters, both
    # vtables and their four implementations, the shared escape routine,
    # panic Locations, imports and all 25 displacement controls.
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        for prefix in ("node.", "serde_core-"):
            file, = folder.glob("hl." + prefix + "*.o")
            (Path(tmp) / ("hl-" + prefix.strip(".-") + ".o")).symlink_to(file)
        entry, raw = socket.replay(Path(tmp), r.read, r.idx, r.dyn)
    a = socket.ENTRY
    pc = local.symbols[name]
    require(entry["symbol"] == name and pc == linked[a], "socket definition")
    require(not elf.differences(local.frame(pc), node.frame(a)), "socket frame")
    code = local.body(pc, len(raw))
    live = bytearray(raw)
    for rec, dest in zip(entry["relocations"], socket.GOALS, strict=True):
        i, label = rec["offset"], rec["symbol"]
        addr = r.destination(code, pc, i)
        p.bind(linked, dest, addr)
        if dest in socket.SLOTS:
            require(local.slots[addr] == label, "socket GOT")
        elif dest in (r.RES, r.ESC, socket.V4, socket.V6):
            require(local.symbols[p.symbol(label)] == addr, "socket callee")
        elif dest in socket.DATA:
            b = socket.DATA[dest]
            require(p.read(local, ".rodata", addr, len(b)) == b, "socket constant")
        elif dest in socket.LOC:
            suffix, line, col = socket.LOC[dest]
            _, n, l, c = struct.unpack("<QQII", p.read(local, ".data.rel.ro", addr, 24))
            ref = local.slots[addr]
            path = local.symbols[ref] if ref in local.symbols else int(ref, 16)
            require((l, c) == (line, col) and
                    p.read(local, ".rodata", path, n).endswith(suffix),
                    "socket Location")
        else:
            require(dest in (socket.BUF, socket.ERROR), "socket table")
            require(p.read(local, ".data.rel.ro", addr, 24) == r.read(dest, 24), "socket layout")
        struct.pack_into("<i", live, i, addr-pc-i-4)
    require(live == code, "socket link")
    for adapter, slot in ((socket.V4, 0x64E11C8), (socket.V6, 0x64E11C0)):
        addr = linked[adapter]
        code = local.body(addr, 9)
        # Both unplaced bodies are identical. Only the slots select V4 or V6.
        require(code[:5] == r.body(adapter)[:5] and
                socket.SLOTS[slot][1] in local.slots[r.destination(code, addr, 5)], "address family")
    return entry["source_body_sha256"]


def check_hex(folder, local, name, pc):
    """Bind all 15 fields using the earlier impl-serde operand inventory."""
    base = 0x2EABB50
    path = ITEMS / "RE-002-node115-rust-impl-serde-hex-bindings/references.tsv"
    with path.open() as file:
        refs = [row for row in csv.DictReader(file, delimiter="\t") if int(row["root_va"], 16) == base]
    require(len(refs) == 15, "hex reference map")
    definitions = []
    for file in folder.glob("hl.impl_serde.*.o"):
        obj = elf.Object(file.read_bytes())
        for ns, i, at, n in obj.functions():
            if name in ns and at == 0 and n == obj.sh[i][5]:
                definitions.append((obj, i))
    (obj, i), = definitions
    want = target().frame(base)
    raw = obj.section(i)
    require(len(raw) == want["range"] == 398 and local.symbols[name] == pc, "hex function")
    for frame in (obj.frame(i, 0), local.frame(pc)):
        differences = elf.differences(frame, want)
        require(not differences or (differences == ["cfa"] and
                elf.trimmed(frame["cfa"]) == elf.trimmed(want["cfa"])), "hex unwind")
    native, live = r.body(base), local.body(pc, len(raw))
    bindings = {}
    placed = bytearray(raw)
    linked = bytearray(raw)
    const = {0x455D40: b"0123456789abcdef", 0x6408A6: b"assertion failed: v.len() > 1 + bytes.len() * 2"}
    slots = {0x64DF570: (0x16817E0, "slice_index_fail"), r.PANIC: p.GOT[r.PANIC],
             0x64DF620: (0x1680CBF, "panic_bounds_check")}
    for (off, (kind, idx, addend)), row in zip(sorted(obj.relocations(i).items()), refs, strict=True):
        dest = int(row["target_va"], 16)
        pos = int(row["instruction_va"], 16) - base + int(row["displacement_offset"])
        require((off, kind, addend) == (pos, int(row["source_relocation_type"]), -4) and
                raw[off:off+4] == bytes(4) and r.destination(native, base, off) == dest, "hex operand")
        actual = r.destination(live, pc, off)
        p.bind(bindings, dest, actual)
        symbol = obj.symbol(idx)
        if dest in slots:
            goal, role = slots[dest]
            require(kind == 9 and role in symbol and r.dyn[dest] == goal and
                    local.slots[actual] == symbol, "hex panic")
        elif dest in const:
            data = const[dest]
            require(kind == 2 and r.read(dest, len(data)) == data ==
                    p.read(local, ".rodata", actual, len(data)), "hex constant")
        else:
            _, size, line, col = struct.unpack("<QQII", p.read(local, ".data.rel.ro", actual, 24))
            _, old_size, old_line, old_col = struct.unpack("<QQII", r.read(dest, 24))
            ref = local.slots[actual]
            ptr = local.symbols[ref] if ref in local.symbols else int(ref, 16)
            suffix = b"src/serialize.rs"
            require(kind == 2 and (line, col) == (old_line, old_col) and
                    r.read(r.dyn[dest], old_size).endswith(suffix) and
                    p.read(local, ".rodata", ptr, size).endswith(suffix), "hex Location")
        struct.pack_into("<i", placed, off, dest-base-off-4)
        struct.pack_into("<i", linked, off, actual-pc-off-4)
    require(placed == native and linked == live, "hex placement")
    print("to_hex_raw", len(raw), "bytes", len(refs), "fields", r.sha(raw), r.sha(native))
    return r.sha(raw)


def inspect(folder):
    node = target()
    obj, funcs, first = locate(folder, "4diag6stream")
    fo = elf.Object(next(folder.glob("hl.node.*.o")).read_bytes())
    local = elf.Image((folder / "hl").read_bytes())
    for stem in ("4diag6stream", "4diag8write_at"):
        require(p.row_edge(obj, funcs, stem, local) == first, "row identity")
    linked, names = {}, {ROW: first}
    body, report = p.inspect_one(ROW, obj, fo, funcs[first], first, names, node, local, linked, 0)
    for a in (r.STAMP, r.DISPLAY, r.DROP, *r.METHODS.values(), r.ESC):
        n = names[a]
        p.inspect_one(a, obj, fo, funcs[n], n, names, node, local, linked, 0)
    for path in folder.glob("hl.base*.o"):
        data = path.read_bytes()
        aux = elf.Object(data)
        rows = [i for ns, i, off, size in aux.functions() if names[p.LINE] in ns]
        if rows:
            idx, = rows
            base = ELFFile(io.BytesIO(data))
            p.inspect_one(p.LINE, base, aux, base.get_section(idx), names[p.LINE],
                          names, node, local, linked, 0)
            break
    else:
        raise ValueError("missing Liner::line")
    key = socket_check(folder, names[socket.ENTRY], node, local, linked)
    require(len(set(linked.values())) == len(linked), "merged endpoints")
    hexf = local.slots[linked[HEX]]
    hex_sha = check_hex(folder, local, hexf, local.symbols[hexf])
    for a in (r.RES, 0x14CAC50):
        print("outside comparison", hex(a), local.frame(linked[a])["range"], node.frame(a)["range"])
    print("stream", len(body), len(report["relocations"]), "fields", len(report["sites"]), "call-site ranges")
    return body, dict(sha256=r.SHA, records=[report], socket_object_sha256=key, hex_object_sha256=hex_sha)


def clock(folder):
    """The earlier 80-byte transfer now carries the actual address at offset 48."""
    old = ITEMS / "RE-008-node115-clocked-consensus-records"
    row, = [a for a in json.loads((old / "census.json").read_text())["records"] if a["start"] == CLOCK]
    found = {}
    for path in folder.glob("probe.probe.*.o"):
        data = path.read_bytes()
        obj = elf.Object(data)
        for ns, i, pos, size in obj.functions():
            for name in ns:
                if "6stream17h" in name or "records3put" in name:
                    found[name] = obj, i, size
    name, = [n for n in found if "6stream17h" in n]
    fo, index, size = found[name]
    obj = ELFFile(io.BytesIO(fo.data))
    names = {}
    sec = obj.get_section(index)
    b = sec.data()
    off = row["source_offset"]
    require(name in [n for ns, i, pos, length in fo.functions()
                     if i == index and pos == 0 and length == len(b) for n in ns], "clock symbol")
    require(b == (old / "bodies.bin").read_bytes()[off:off+size] and
            r.sha(b) == row["source_body_sha256"], "clock transfer")
    fields = []
    for (rel, label), prior in zip(r.relocations(obj, sec), row["relocations"], strict=True):
        dest = int(prior["endpoint"], 16)
        kind, role = p.role(dest)
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) ==
                (prior["offset"], prior["type"], -4) and kind == prior["type"] and role in label,
                "clock field")
        if dest in p.GOT:
            require(r.dyn[dest] == p.GOT[dest][0], "clocked GOT")
        p.bind(names, dest, p.symbol(label))
        fields.append(dict(offset=rel["r_offset"], width=4, addend=-4,
                           role=role, kind=kind, destination=dest))
    require(p.place(b, CLOCK, fields) == r.body(CLOCK), "clock placement")
    have, want = fo.frame(index, 0), target().frame(CLOCK)
    diff = elf.differences(have, want)
    require(not diff or (diff == ["cfa"] and have["cfa"] == want["cfa"] + bytes(4)
                         and elf.trimmed(have["cfa"]) == elf.trimmed(want["cfa"])), "clock unwind")
    print("clocked body", len(b), "bytes, CFI padding", len(have["cfa"])-len(want["cfa"]),
          "row in this build", found[names[ROW]][2])
    return dict(start=CLOCK, source_offset=off, source_body_sha256=r.sha(b),
                target_body_sha256=r.sha(r.body(CLOCK)), sites=want["sites"], relocations=fields)
