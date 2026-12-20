"""Trace two RPC diagnostic writers from their producers through the tested ThinLTO link."""
from functools import lru_cache
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
parent = HERE.parent / "RE-008-i3926-incoming-stream-writer/match.py"
spec = importlib.util.spec_from_file_location("stream_positions", parent)
stream = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stream)
p, elf, r, require = stream.p, stream.elf, stream.r, stream.require

REQUEST, TIMEOUT = 0x50E55F0, 0x50E7170
CLOCK_REQUEST, CLOCK_TIMEOUT = 0x4E3E650, 0x4E40220
QUERY, ROUND, HASH, RAW = 0x4FAED00, 0x50783D0, 0x5073B20, 0x4E1C250
DEC, LINE, HEX = 0x54282A0, p.LINE, stream.HEX
R2, GROW, GROW2 = 0x14CAC50, 0x5963650, 0x14CAB60
LINER, BUF, FILES = 0x4E507B0, 0x582C410, 0x4E4DF70
E2, E3 = 0x14C4D00, 0x57E1970
CLOSE, MOVE = 0x64DFE78, 0x64DF568
SLOT, INDEX = 0x64B0BA0, 0x64DF570

# The two writers and query fields use the destinations reported by
# RE-008-node115-query-rows. Resolve identical sections by the incoming
# symbol, including the two reserve / finish_grow pairs and I/O drops.
ROW = [0x64DF480, r.STAMP, r.ESC, HEX, r.ESC, QUERY, r.FREE, r.FREE,
       r.DROP, r.FREE, LINE] + 10*[r.RES] + [R2, 0x64DF498, r.FREE, r.RESUME]
PANIC = [r.MSG, 0x64A1EA0, r.PANIC]
ALLOC = [0x64DF580, 0x64DF588, 0x64DF590, 0x64DF480]
GOALS = {
    REQUEST: ROW, TIMEOUT: ROW,
    CLOCK_REQUEST: [REQUEST if d == p.ROW else d for d in p.GOALS[p.CLOCK]],
    CLOCK_TIMEOUT: [TIMEOUT if d == p.ROW else d for d in p.GOALS[p.CLOCK]],
    QUERY: [0x91997F, ROUND, 0x455420, HASH, 0x64E0B08, r.RES, r.RES],
    ROUND: [r.ESC, DEC, r.COPY] + PANIC + [r.RES]*5,
    HASH: [r.ESC, RAW] + PANIC + [r.RES]*4,
    RAW: [HEX, r.ESC, 0x918564, r.ESC] + [r.RES]*3,
    DEC: [0x9254EA]*3 + [0x64A7FF0, 0x64DF848, 0x64A7FF0, 0x64DF520],
    r.ESC: r.GOALS[r.ESC], LINE: p.GOALS[LINE],
    r.RES: [0x64DF498, GROW, 0x64DF498], R2: [0x64DF498, GROW2, 0x64DF498],
    GROW: ALLOC, GROW2: ALLOC,
    LINER: [0x14C3950, 0x1533E80, E2, BUF, r.FREE, CLOSE, r.FREE,
            r.FREE, CLOSE, FILES, r.FREE, r.RESUME, 0x64DF4C0],
    FILES: [BUF, r.FREE, CLOSE, r.FREE, CLOSE, r.RESUME],
    BUF: [0x64DFFC0, 0x64DFFC8, E3, MOVE, SLOT, MOVE, SLOT, E3, 0x64C34D0,
          INDEX, 0x64C3960, INDEX, 0x64C3960, INDEX, 0x64DF578, r.RESUME, 0x64DF4C0],
    r.DROP: r.GOALS[r.DROP], E2: r.GOALS[r.DROP], E3: r.GOALS[r.DROP],
}
GOT = {
    **p.GOT, 0x64E0B08: (0x5C54800, "Error6syntax"),
    0x64DF580: (0x635A790, "_rjem_rallocx"), 0x64DF588: (0x635A7A0, "_rjem_realloc"),
    0x64DF590: (0x63577F0, "_rjem_mallocx"), INDEX: (0x16817E0, "slice_index_fail"),
    0x64DF578: (0x5CAA040, "4drop4Drop4drop"),
}
DIRECT = {
    **p.DIRECT, REQUEST: "records3put", TIMEOUT: "records3put", QUERY: "diag..Query",
    ROUND: "15serialize_entry", HASH: "15serialize_entry", RAW: "diag13serialize_raw",
    DEC: p.DIRECT[r.DEC], GROW: "11finish_grow", GROW2: "11finish_grow",
    BUF: "BufWriter$LT$W$GT$$u20$as", FILES: "Option$LT$std..io..buffered..bufwriter",
    E3: p.DIRECT[E2],
}
IMPORTS = {r.COPY: "memcpy", r.RESUME: "_Unwind_Resume", CLOSE: "close",
           0x64DFFC0: "write", 0x64DFFC8: "__errno_location", MOVE: "memmove"}
LITERALS = {
    0x91997F: b"after_round", 0x455420: b"until_block_hash", 0x918564: b"0x",
    r.MSG: p.DATA[r.MSG], 0x9254EA: p.DATA[r.DIGITS],
}
LOCATIONS = {0x64A1EA0: (b"src/ser.rs", 641, 42), 0x64A7FF0: (b"src/lib.rs", 224, 1),
             0x64C34D0: (b"src/io/buffered/bufwriter.rs", 211, 29),
             0x64C3960: (b"src/slice/index.rs", 1020, 51)}
SITES = (
    (0x5A77350, 0x5A77E55, b"Received rpc request", 0x5A77EB9, CLOCK_REQUEST, 0x4E3E7E9, REQUEST),
    (0x59F73D0, 0x59F8ADD, b"Peer timed out", 0x59F8B0E, CLOCK_TIMEOUT, 0x4E403AD, TIMEOUT),
)


def role(dest):
    if dest in IMPORTS:
        return (4 if dest == r.RESUME else 9), IMPORTS[dest]
    if dest in GOT:
        return 9, GOT[dest][1]
    if dest in DIRECT:
        return 4, DIRECT[dest]
    if dest in LITERALS:
        return 2, "digit table" if dest == 0x9254EA else LITERALS[dest].decode()
    if dest == SLOT:
        return 2, "buffered write error"
    suffix, line, col = LOCATIONS[dest]
    return 2, f"{suffix.decode()} {line}:{col}"


def callers():
    for start, label, literal, site, clock, field, row in SITES:
        for base, pc, dest in ((start, site, clock), (clock, field, row)):
            ins = {base+j.address: j for j in r.decode(r.body(base))}
            call = ins[pc]
            require(call.bytes[0] == 0xE8 and r.destination(call.bytes, pc, 1) == dest,
                    "caller destination")
            print("edge", hex(base), hex(pc), call.bytes.hex(), hex(dest))
        ptr = r.destination(r.read(label, 7), label, 3)
        require(r.read(ptr, len(literal)) == literal, "diagnostic label")
        print(hex(label), hex(ptr), literal)
    for va, name in IMPORTS.items():
        p.import_at(stream.target(), va, name)


@lru_cache(maxsize=None)
def offsets(a):
    b = r.body(a)
    result = []
    for i in r.decode(b):
        off = i.address + i.size - 4
        if "rip" in i.op_str or (i.size >= 5 and i.mnemonic.startswith(("j", "call"))
                                 and i.op_str.startswith("0x") and
                                 not a <= r.destination(b, a, off) < a+len(b)):
            result.append(off)
    require([r.destination(b, a, i) for i in result] == GOALS[a], f"external edges {a:#x}")
    return result


def place(raw, a, fields, live=None):
    require(len(raw) == r.idx[a]["end"]-a, "whole FDE")
    require([f["offset"] for f in fields] == offsets(a), "operand sites")
    placed = bytearray(raw)
    for field, dest in zip(fields, GOALS[a], strict=True):
        off = field["offset"]
        require((field["width"], field["addend"], field["destination"]) == (4, -4, dest) and
                (field["kind"], field["role"]) == role(dest), "field identity")
        require(raw[off:off+4] == bytes(4), "dirty placeholder")
        pc, end = (a, dest) if live is None else (live[0], live[1][dest])
        struct.pack_into("<i", placed, off, end-pc-off-4)
    return bytes(placed)


def object_row(paths):
    functions, objects = {}, {}
    for file in paths:
        obj = elf.Object(file.read_bytes())
        for names, sec, off, size in obj.functions():
            if off == 0 and size == obj.sh[sec][5]:
                for name in names:
                    functions.setdefault(name, []).append((obj, sec))
        for at, kind, sec, value, size in obj.syms:
            if kind == 1 and 0 < sec < len(obj.sh) and size:
                objects[obj.text(at)] = obj, sec, value
    return functions, objects


def resolve(obj, index, objects):
    _, _, sec, start, _ = obj.syms[index]
    if sec == 0:
        return objects[obj.symbol(index)]
    return obj, sec, start


def check_data(obj, idx, objects, dest, app, addr):
    src, sec, start = resolve(obj, idx, objects)
    blob = src.section(sec)[start:]
    if dest in LITERALS:
        reference = LITERALS[dest]
        require(blob[:len(reference)] == r.read(dest, len(reference)) == reference ==
                p.read(app, ".rodata", addr, len(reference)), "constant")
        return
    native = r.read(dest, 24)
    local = p.read(app, ".data.rel.ro", addr, 24)
    rel, link, add = src.relocations(sec)[start]
    require((rel, blob[:8]) == (1, bytes(8)), "data pointer")
    owner, section, offset = resolve(src, link, objects)
    path = owner.section(section)[offset+add:]
    pointer = app.slots[addr]
    va = app.symbols[pointer] if pointer in app.symbols else int(pointer, 16)
    sizes = [int.from_bytes(b[8:16], "little") for b in (blob, native, local)]
    source = path[:sizes[0]]
    node = r.read(r.dyn[dest], sizes[1])
    linked = p.read(app, ".rodata", va, sizes[2])
    require(blob[16:24] == native[16:] == local[16:], "location metadata")
    if dest == SLOT:
        require(source == node == linked == b"failed to write the buffered data", "write failure")
    else:
        suffix, line, col = LOCATIONS[dest]
        require(all(s.endswith(suffix) for s in (source, node, linked)) and
                native[16:] == struct.pack("<II", line, col), "source coordinates")


def frame(obj, sec, app, pc, a):
    target = stream.target().frame(a)
    for trial in [obj.frame(sec, 0), app.frame(pc)]:
        delta = elf.differences(trial, target)
        require(not delta or (delta == ["cfa"] and elf.trimmed(trial["cfa"]) == elf.trimmed(target["cfa"])),
                f"unwind mismatch {a:#x} {delta}")
    return dict(cie=target["cie"].hex(), cfa=target["cfa"].hex(),
                personality=target["personality"], sites=target["sites"] or [],
                table=(target["lsda"] or b"").hex())

def roots(funcs, app):
    names = {}
    for tag, clock, row in (("request", CLOCK_REQUEST, REQUEST), ("timeout", CLOCK_TIMEOUT, TIMEOUT)):
        clock_name, = [n for n in funcs if f"4diag7{tag}17h" in n]
        names[clock] = clock_name
        direct, = [n for n in funcs if f"4diag10{tag}_at17h" in n]
        for n in (direct, clock_name):
            (obj, sec), = funcs[n]
            pc = app.symbols[n]
            code = app.body(pc, obj.sh[sec][5])
            (off, callee), = [(off, p.symbol(obj.symbol(i))) for off, (kind, i, add) in
                              obj.relocations(sec).items() if kind == 4 and add == -4 and
                              "records3put" in obj.symbol(i)]
            require(code[off-1] == 0xE8 and r.destination(code, pc, off) == app.symbols[callee],
                    "linked caller")
            p.bind(names, row, callee)
            print("caller", tag, "clock" if n == clock_name else "fixed", hex(off-1), hex(row))
    return names


def inspect(folder, profile=None):
    app = elf.Image((folder / "hl").read_bytes())
    paths = [path for path in sorted(folder.glob("hl.*.o")) if
             path.name.startswith(("hl.node.", "hl.base.", "hl.impl_serde.", "hl.std-"))]
    funcs, objects = object_row(paths)
    names = roots(funcs, app)
    if profile:
        calls = profile.read_text().splitlines()
        require(len(calls) == 2 and all(sum("inlined into '" + names[a] + "'" in s for s in calls) == 1
                                       for a in (REQUEST, TIMEOUT)), "two selected owners")
    # The same mangled local destructor name can occur in several codegen
    # units. Follow a defined relocation back to its own object and section.
    # Match the precise linked address, never the last occurrence by name.
    functions = {(n, value) for n, kind, value in app._symtab(".symtab", ".strtab") if kind == 2}
    buffer, reports, bindings, definitions = bytearray(), [], {}, {}
    for a, goals in GOALS.items():
        name = names[a]
        if a in definitions:
            obj, sec = definitions[a]
            require((obj, sec) in funcs[name], "definition identity")
        else:
            (obj, sec), = funcs[name]
        raw, native = obj.section(sec), r.body(a)
        require(len(raw) == len(native) == stream.target().frame(a)["range"], "FDE extent")
        pc = bindings[a] if a in bindings else app.symbols[name]
        require((name, pc) in functions, "linked function")
        live = app.body(pc, len(raw))
        metadata = frame(obj, sec, app, pc, a)
        visible = []
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), goals, strict=True):
            typ, want = role(dest)
            label = obj.symbol(i)
            require((kind, add) == (typ, -4) and raw[off:off+4] == bytes(4),
                    f"compiler operand {a:#x}+{off:#x}")
            actual = r.destination(live, pc, off)
            p.bind(bindings, dest, actual)
            if dest in IMPORTS:
                require(label == want, f"import {label}")
                p.import_at(app, actual, want)
            elif dest in GOT:
                require(want in label and r.dyn[dest] == GOT[dest][0] and app.slots[actual] == label,
                        f"GOT {dest:#x} {label}")
                if dest in (0x64E13D8, 0x64E13E0):
                    n = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], n) == r.read(r.dyn[dest], n),
                            "escape data")
            elif dest in DIRECT:
                require(want in label, f"callee {dest:#x} {label}")
                key = p.symbol(label)
                require((key, actual) in functions, f"local symbol {key}")
                p.bind(names, dest, key)
                owner = obj.syms[i][2]
                if owner and dest in GOALS:
                    p.bind(definitions, dest, (obj, owner))
            else:
                check_data(obj, i, objects, dest, app, actual)
            visible.append(dict(offset=off, width=4, kind=kind, addend=add, role=want, destination=dest))
        require(place(raw, a, visible, (pc, bindings)) == live, "local link")
        require(place(raw, a, visible) == native, "target placement")
        counts = p.compare(raw, native, visible)
        require(counts["relocation_qualified"], "fixed difference")
        print(hex(a), len(raw), "raw", counts["raw_equal_bytes"],
              "fixed", counts["equal_non_relocation_bytes"], "fields", len(visible),
              "sites", len(metadata["sites"]), r.sha(raw), r.sha(native))
        reports.append(dict(start=a, end=a+len(raw), source_offset=len(buffer),
                            source_body_sha256=r.sha(raw), target_body_sha256=r.sha(native),
                            relocations=visible, comparison=counts, **metadata))
        buffer.extend(raw)
    require(len(set(bindings.values())) == len(bindings), "collapsed destinations")
    key = app.slots[bindings[HEX]]
    hex_sha = stream.check_hex(folder, app, key, app.symbols[key])
    for slot in (r.STAMP, 0x14C3950, 0x1533E80, 0x64E0F80, 0x64E0020, 0x64E0008, 0x64E0010):
        if slot in GOT:
            src, dest = app.symbols[app.slots[bindings[slot]]], GOT[slot][0]
        else:
            src, dest = bindings[slot], slot
        print("outside", hex(dest), "test and node", app.frame(src)["range"], stream.target().frame(dest)["range"])
    print(len(reports)+1, "functions", len(buffer)+398, "bytes",
          sum(len(t["relocations"]) for t in reports)+15, "fields",
          sum(len(t["sites"]) for t in reports), "exception ranges")
    return bytes(buffer), dict(sha256=r.SHA, records=reports, hex_object_sha256=hex_sha)
