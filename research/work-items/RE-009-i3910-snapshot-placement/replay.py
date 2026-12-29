#!/usr/bin/env python3
"""RE-009 #3910: predict snapshot cleanup fields from disjoint witnesses, then compare."""

import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
SNAP = Path("src/node115-db/src/snapshot.rs")
API = Path("src/info-api/src/save_l4_snapshots.rs")
OPTIONS = Path("src/info-api/src/response.rs")
SHIM = ITEMS / "RE-009-i3910-storage-snapshot-drops-wave2/jem_shim.rs"
PREV = ITEMS / "RE-009-node115-i3910-pair-b"
sys.path[:0] = [str(PREV.resolve()), str(Path("tools").resolve())]
import verify as frame
from fde_extents import eh_frame_records, uleb

check = frame.check
digest = frame.sha
# Scope only, no destination operands. Disjoint incoming transfers must find every PC.
PRIMARY = {
    0x1c539b0, 0x1c53d70, 0x22f9a90, 0x22fa360, 0x230af10, 0x2428410, 0x2428930,
    0x2480b30, 0x24832e0, 0x24a9b70, 0x24aa210, 0x26a7c50, 0x26a8140, 0x2774b90,
    0x2775200, 0x2dd7600, 0x2dd80f0, 0x5b0a170, 0x5b0a760,
}
# These are disjoint, already-linked compiler outputs, not measured cleanup callers.
# Role, source packet suffix, source file offset, complete FDE size, VA, SHA-256.
WITNESSES = [
    ("_rjem_sdallocx", "jemalloc-source-link", 84307, 165, 0x635de30,
     "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61"),
    ("panic_in_cleanup", "sysroot-call-link", 3181, 20, 0x1680cab,
     "7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d91d8fb1e50be9846e7"),
    ("rust_eh_personality", "std-vtable-link", 4788, 1439, 0x5cad7b0,
     "fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677"),
    ("unwrap_failed", "sysroot-call-link", 3129, 25, 0x1680c10,
     "6c62896561a5c8454ceb1945a882a798dcaefe52e78852cbbfee08835a16a81e"),
]


def only(seq, why):
    seq = set(seq)
    check(len(seq) == 1, why)
    return seq.pop()


def api_source(tag, levels):
    """Change only the probe copy in the build's temporary directory."""
    s = API.read_text(encoding="utf-8")
    order = "pub enum OrderRow<A, T> {"
    first = "    WithTriggers { levels: [Vec<R>; 2], triggers: Vec<R> },"
    second = "    Levels([Vec<R>; 2]),"
    check(s.count(order) == 1 and s.count(first+"\n"+second) == 1, "API layout source changed")
    if tag:
        s = s.replace(order, "#[repr(u64)]\n" + order)
    if levels:
        s = s.replace(first+"\n"+second, second+"\n"+first)
    return s


def build(out, tag=True, levels=True, counts=(2, 16)):
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    (out / "save_l4_snapshots.rs").write_text(api_source(tag, levels), encoding="utf-8")
    opts, = re.findall(r"(?m)^#\[derive\([^\n]+\)\]\npub struct L4SnapshotOptions \{[^}]+\}",
                       OPTIONS.read_text(encoding="utf-8"))
    (out / "response.rs").write_text(opts+"\n", encoding="utf-8")
    shutil.copyfile(SNAP, out / "snapshot.rs")
    shutil.copyfile(HERE / "rows.rs", out / "rows.rs")
    shim = out / "libjem_shim.rlib"
    subprocess.run(flags + ["--crate-type=rlib", "--crate-name=jem_shim", "-o", shim, SHIM],
                   check=True)
    objects = {}
    for count in counts:
        dst = out / str(count)
        dst.mkdir()
        subprocess.run(flags + ["--crate-type=bin", "--crate-name=snapshot_placement",
                                f"-Ccodegen-units={count}", "-Clto=thin", "-Csave-temps",
                                "-Clink-arg=-Wl,--threads=1", "--extern", f"jem_shim={shim}",
                                "-o", dst / "probe", out / "rows.rs"], check=True)
        for obj in sorted(dst.glob("probe.snapshot_placement.*.rcgu.o")):
            objects[count, obj.name] = obj.read_bytes()
    return objects


def stride(name):
    check("..OrderRow$LT$" in name, "order projection missing")
    if "..Wide$GT$" in name:
        return 208
    check("..Record$GT$" in name, "order payload")
    return 200


def role(sym):
    if sym == "_rjem_sdallocx" or sym == "_Unwind_Resume":
        return sym
    if sym.endswith("16panic_in_cleanup"):
        return "panic_in_cleanup"
    if sym.endswith("13unwrap_failed"):
        return "unwrap_failed"
    if sym.startswith(".data.rel.ro."):
        return sym
    if "btree3map" in sym and "10dying_next" in sym:
        return "dying_next"
    if "DropGuard" in sym:
        return "guard" + str(stride(sym))
    if "..BookRows$LT$" in sym:
        return "rows" + str(stride(sym))
    if "..Record$GT$" in sym and "..OrderRow$LT$" not in sym:
        return "record"
    check("alloc..vec..Vec$LT$" in sym, "unexpected symbol " + sym)
    return "vec" + str(stride(sym))


class Body:
    def __init__(self, obj, name, key):
        self.obj = obj
        self.name = name
        self.key = key
        sec = ".text." + name
        self.raw = obj.get(sec)
        obj.function(name, len(self.raw))
        self.rels = list(obj.rels(sec))
        self.mask = {i for p, *_ in self.rels for i in range(p, p+4)}
        check(len(self.mask) == 4 * len(self.rels) and max(self.mask) < len(self.raw), "fields")
        table = ".gcc_except_table." + name
        self.lsda = obj.get(table) if table in obj.names else b""
        check(".rela" + table not in obj.names, "unhandled LSDA relocation")

    def accepts(self, data):
        return len(self.raw) == len(data) and all(i in self.mask or x == y
                                                for i, (x, y) in enumerate(zip(self.raw, data)))


def extract(objects):
    """Follow compiler symbols from the two map paths, independently of linked node bytes."""
    templates = {}
    units = {key: frame.Elf(blob, 1) for key, blob in objects.items()}

    def child(body, offset):
        sym, = [s.removeprefix(".text.") for p, _, s, _ in body.rels if p == offset]
        key, = [k for k, obj in units.items() if k[0] == body.key[0] and ".text."+sym in obj.names]
        return Body(units[key], sym, key)

    def put(name, body):
        prior = templates.setdefault(name, body)
        check((body.name, body.key) == (prior.name, prior.key), "ambiguous local copy " + name)

    for key, obj in units.items():
        for sec in obj.names:
            if not sec.startswith(".text.") or obj.sec[sec][2] != 194 or "IntoIter" not in sec:
                continue
            it = Body(obj, sec[6:], key)
            row, guard = child(it, 130), child(it, 176)
            w = str(stride(row.name))
            check("..BookRows" in row.name and "drop_key_val" not in row.name and
                  "DropGuard" in guard.name and child(guard, 87).name == row.name,
                  "value drop and unwind guard disagree")
            if key[0] == 2:
                put("inlined"+w, it)
                put("short"+w, row)
                put("dying_next", child(it, 25))
            else:
                put("map"+w, it)
                put("rows"+w, row)
                put("guard"+w, guard)
                put("vec"+w, child(row, 779))
                put("record", child(row, 80))
    check(len(templates) == 14, "compiler output incomplete")
    for w in ("208", "200"):
        inline, separate = (templates[k+w] for k in ("inlined", "map"))
        check(inline.raw == separate.raw and len(inline.lsda) == 40 and len(separate.lsda) == 36,
              "IntoIter negative compiler control")
        vec = child(templates["short"+w], 47)
        check(vec.raw == templates["vec"+w].raw and vec.lsda == templates["vec"+w].lsda,
              "short and long vector model disagree")
    # ThinLTO assigns different promotion suffixes. Require the same original
    # symbol, including its Rust disambiguator, across both codegen contexts.
    for k, body in templates.items():
        if k.startswith("inlined"):
            continue
        for _, _, s, _ in body.rels:
            name = role(s)
            if name in templates:
                check(s.removeprefix(".text.").split(".llvm.")[0] ==
                      templates[name].name.split(".llvm.")[0], "compiler callee symbol " + s)
    return templates


def disassemble(data):
    """Decode exactly the supplied section with GNU binutils, never a surrounding symbol."""
    with tempfile.TemporaryDirectory() as temp:
        body = Path(temp) / "code"
        body.write_bytes(data)
        asm = subprocess.check_output([shutil.which("gobjdump") or "objdump", "-D", "-b", "binary",
                                       "-m", "i386:x86-64", "--no-show-raw-insn", body], text=True)
    result = {int(a, 16): op for a, op in re.findall(r"(?m)^\s*([\da-f]+):\s+(\w+)", asm)}
    check(0 in result, "missing first instruction")
    return result


class Bindings:
    """Decode direct edges only in disjoint witnesses. PRIMARY bytes are unavailable."""

    def __init__(self, elf, fdes):
        self.elf, self.fdes = elf, fdes
        self.relative = {p: v for p, info, v in struct.iter_unpack("<QQq", elf.get(".rela.dyn"))
                         if info == 8}
        self.paths, self.helpers, self.ins = {}, {}, {}
        self.slots = {}
        for k, packet, off, n, addr, expected in WITNESSES:
            path = ITEMS / ("RE-002-node115-" + packet) / "linked-code.bin"
            ref = path.read_bytes()[off:off+n]
            check(digest(ref) == expected and self.code(addr, n) == ref, k + " linked witness")
            self.helpers[k] = [str(path), off, n, hex(addr), expected]
            self.slots[k] = only(
                (s for s, v in self.relative.items() if v == addr), "unique " + k)
        slot, = [p for p, typ, sym, a in elf.rels(".plt")
                 if sym == "_Unwind_Resume" and (typ, a) == (7, 0)]
        plt = elf.get(".plt")
        base = elf.sec[".plt"][0]
        stub = only((base+i for i in range(0, len(plt)-5, 16)
                     if plt[i:i+2] == b"\xff\x25" and
                     base+i+6+struct.unpack_from("<i", plt, i+2)[0] == slot), "resume stub")
        self.slots["_Unwind_Resume"] = stub
        self.helpers["_Unwind_Resume"] = [hex(stub), elf.va(".plt", stub, 6).hex(), hex(slot)]

    def code(self, pc, size):
        check(pc not in PRIMARY and self.fdes[pc]["end"] == pc+size, "witness extent")
        return self.elf.va(".text", pc, size)

    def edge(self, pc, size, offset, kind="call"):
        raw = self.code(pc, size)
        if pc not in self.ins:
            self.ins[pc] = disassemble(raw)
        prefix = {"call": b"\xe8", "jmp": b"\xe9", "got": b"\xff\x15"}[kind]
        op = self.ins[pc][offset]
        check(raw[offset:].startswith(prefix) and op == ("call" if kind == "got" else kind),
              "instruction boundary or kind")
        end = offset + len(prefix) + 4
        p = pc+end + struct.unpack_from("<i", raw, end-4)[0]
        dest = self.relative[p] if kind == "got" else p
        check(dest in self.fdes, "edge outside FDE starts")
        self.paths[hex(pc+offset)] = [hex(pc), size, raw[offset:end].hex(), kind, hex(p), hex(dest)]
        return dest

    def search(self, template):
        n = len(template.raw)
        candidates = [p for p, row in self.fdes.items() if p not in PRIMARY and row["end"]-p == n]
        return sorted(p for p in candidates if template.accepts(self.code(p, n)))


def producers(b):
    """Anchor both wrappers to the same two #115 source-location records."""
    result = {}
    expected = b"info_server/src/save_l4_snapshots.rs"
    for pc in (0x273bb10, 0x273bd20):
        children = [b.edge(pc, 521, p) for p in (0x7f, 0x140)]
        locs = []
        for off, col in ((0xf6, 80), (0x14b, 45)):
            raw = b.code(pc, 521)[off:off+7]
            check(b.ins[pc][off] == "lea" and raw[:3] == b"\x48\x8d\x0d", "L4 source LEA")
            addr = pc+off+7+struct.unpack_from("<i", raw, 3)[0]
            path = b.relative[addr]
            row = b.elf.va(".data.rel.ro", addr, 24)
            check(row == struct.pack("<QQII", 0, len(expected), 51, col) and
                  b.elf.va(".rodata", path, len(expected)) == expected, "L4 source location")
            locs.append([hex(pc+off), raw.hex(), hex(addr), row.hex(), hex(path), expected.decode()])
        result[pc] = (children, locs)
    return result


def reachable(b, root):
    """Only static paths through outside FDEs count as independent incoming evidence."""
    paths = {root: []}
    queue = [root]
    for src in queue:
        check(src not in PRIMARY, "traversed held-out cleanup")
        for site, row in b.paths.items():
            if int(row[0], 16) != src:
                continue
            dst = int(row[-1], 16)
            if dst not in paths:
                paths[dst] = paths[src]+[site]
                if dst not in PRIMARY:
                    queue.append(dst)
    check(PRIMARY <= paths.keys(), "L4 consumer paths incomplete")
    return {hex(p): paths[p] for p in PRIMARY}


def iterator(b, body):
    """Bind two distinct navigate.rs locations. Equal string contents alone are ambiguous."""
    site = only([b.edge(p, 171, 0x96) for p in (0x188f8f0, 0x1891b40, 0x1893f60)],
                "independent iterator callers")
    b.slots["dying_next"] = site
    loc, refs = {}, []
    for p, kind, sym, add in body.rels:
        if kind != 2:
            continue
        # These disjoint FDEs are the three recorded Wave 20 siblings.
        # Resolve from their LEAs again without consuming prior numeric bindings.
        sources = []
        for sibling in (0x2441210, 0x2445ab0, 0x244fcf0):
            data = b.code(sibling, 938)
            check(sibling != site and data[p-3:p] == b"\x48\x8d\x3d" and
                  disassemble(data)[p-3] == "lea", "sibling location")
            sources.append(sibling+p+4+struct.unpack_from("<i", data, p)[0])
        d = only(sources, "divergent sibling location")
        obj = body.obj
        row = obj.get(sym)
        (q, typ, name, offset), = obj.rels(sym)
        check((q, typ, add) == (0, 1, -4) and len(row) == 24, "location relocation")
        ptr, size, line, col = struct.unpack("<QQII", row)
        text = obj.get(name, offset, size)
        check(ptr == 0 and row == b.elf.va(".data.rel.ro", d, 24), "location descriptor")
        check(text == b.elf.va(".rodata", b.relative[d], size), "location path")
        loc[sym] = d
        refs.append([p, hex(d), row.hex(), hex(b.relative[d]), text.decode(), line, col])
    check(len(set(loc.values())) == 2, "two location descriptors")
    b.helpers["dying_next"] = [hex(site), ["0x2441210", "0x2445ab0", "0x244fcf0"], refs]
    return site, loc


def bind(b, templates):
    """Predict roles using only incoming edges, layout and unrelocated helper instructions."""
    edge = b.edge
    vecs = {w: b.search(templates["vec"+w]) for w in ("208", "200")}
    guards = b.search(templates["guard208"])
    check(all(len(v) == 8 for v in vecs.values()) and len(guards) == 5, "helper census")
    check(b.search(templates["guard200"]) == guards, "guard census")
    pairs = list(zip(vecs["208"], vecs["200"]))
    check(all(a < z for a, z in pairs) and all(z < a for (_, z), (a, _) in zip(pairs, pairs[1:])),
          "alternating vector strides")

    # Four independent L4 producers. Each calls an insert, a row drop,
    # a recursive cleanup, a map iterator drop and a single-vector drop.
    low, high, maps, wide, records = {}, {}, {}, {}, set()
    roots = producers(b)
    apis = {api for group, _ in roots.values() for api in group}
    check(len(apis) == 4, "four distinct producers")
    collectors = {}
    for api in sorted(apis):
        insert = edge(api, 2099, 0x363)
        short = edge(api, 2099, 0x37c)
        records.add(edge(api, 2099, 0x3c0))
        it = edge(api, 2099, 0x6b9)
        vec = edge(api, 2099, 0x754)
        w = only((s for s, pcs in vecs.items() if vec in pcs), "producer stride")
        check(it == edge(insert, 1872, 0x131), "producer vs insert")
        dest = edge(insert, 1872, 0x73d)
        check(low.setdefault(w, short) == short and maps.setdefault(w, (it, dest)) == (it, dest),
              "same-stride producers disagree")
        collector = edge(insert, 1872, 0x1ba)
        check(collectors.setdefault(w, collector) == collector,
              "collector disagreement")
        vacant = edge(insert, 1872, 0x5f2)
        wide[edge(vacant, 521, 0x1c4)] = w
        wide[edge(vacant, 521, 0x1e2)] = w
        wide[edge(edge(api, 2099, 0x5b5), 341, 0x7f)] = w
        wide[dest] = w
        wide[edge(insert, 1872, 0x728)] = w
    check(set(low) == set(maps) == {"208", "200"}, "both producers")

    # Connect those very same short drops to the high copies, via from_iter
    # and the ELF relative relocation on the out-of-line driftsort_main path.
    for build in collectors.values():
        bulk = edge(build, 431, 0xeb)
        sort = edge(build, 431, 0x174, "got")
        lower_vec = edge(build, 431, 0x187)
        check(lower_vec == edge(build, 431, 0x19c), "from_iter cleanup")
        lower = edge(lower_vec, 223, 0x3b)
        w = only((s for s, pc in low.items() if pc == lower), "from_iter stride")
        check(collectors[w] == build and wide[edge(bulk, 3031, 0x29f)] == w,
              "bulk and vacant entry strides disagree")
        wide[edge(edge(bulk, 3031, 0x699), 224, 0x4b)] = w
        upper_vec = edge(sort, 263, 0xf4)
        short = edge(upper_vec, 223, 0x3b)
        bucket = edge(upper_vec, 223, 0xac)
        check(short == edge(bucket, 40, 0x23, "jmp"), "high bucket")
        high[w] = short
    # The six bucket tail calls are corroboration. No pair-order
    # assumption assigns a stride to the destination.
    for bucket in (0x1c54f60, 0x1c550f0, 0x24ac690, 0x24ac6c0, 0x2778d40, 0x2778ea0):
        check(edge(bucket, 40, 0x23, "jmp") in wide, "outside bucket disagrees")
    record = only(records, "common L4 record")
    writer = only([edge(p, 313, 0x5a) for p in (0x56214f0, 0x5a3b560)] +
                  [edge(p, 254, 0x4a) for p in (0x563df60, 0x5a55220)], "writer record")
    check(writer != record, "writer and L4 code copies conflated")
    check(len(wide) == 12 and len(high) == 2, "row copies")
    plan = {record: ("record", {"record": record}), writer: ("record", {"record": writer})}
    outer = {}
    for w, addresses in vecs.items():
        for a in addresses:
            plan[a] = ("vec"+w, {"record": min((record, writer), key=lambda v: abs(v-a))})
        for a in (low[w], high[w]):
            outer[a] = ("short", w)
    for a, w in wide.items():
        outer[a] = ("rows", w)
    for a, (t, w) in outer.items():
        v = min(vecs[w], key=lambda p: abs(p-a))
        plan[a] = (t+w, {"vec"+w: v, "record": plan[v][1]["record"]})
    check({plan[a][1]["vec"+w] for a, (_, w) in outer.items()} == set(sum(vecs.values(), [])),
          "one-to-one vector assignment")
    # The two nearby guards have the same unrelocated bytes. Keep the
    # address order of the two separate iterator drops and their values.
    iters = sorted(maps.values())
    closest = sorted(sorted(guards, key=lambda p: min(abs(p-it) for it, _ in iters))[:2])
    check(iters[0][1] < iters[1][1], "map/value order")
    for guard, (it, dest) in zip(closest, iters):
        w = wide[dest]
        plan[guard] = ("guard"+w, {"rows"+w: dest})
        plan[it] = ("map"+w, {"rows"+w: dest, "guard"+w: guard})
    check(set(outer) | {it for it, _ in iters} | {record} == PRIMARY and len(plan) == 38,
          "incomplete layout")
    site, locations = iterator(b, templates["dying_next"])
    check(site not in plan, "iterator overlap")
    plan[site] = ("dying_next", locations)
    return plan, {"witness_edges": b.paths, "linked_helpers": b.helpers,
                  "wrapper_locations": {hex(pc): locs for pc, (_, locs) in roots.items()},
                  "incoming_paths": {hex(pc): reachable(b, pc) for pc in roots},
                  "allocator_and_runtime": {k: hex(v) for k, v in b.slots.items()},
                  "vector_candidates": {k: list(map(hex, v)) for k, v in vecs.items()},
                  "guard_candidates": list(map(hex, guards))}


def tables(elf, plan, templates, fdes):
    # The header supplies FDE positions independently of each FDE's own
    # PC and LSDA operands. Predict the latter backwards from the next
    # outside table and the *compiler* lengths, including all padding.
    hdr = elf.get(".eh_frame_hdr")
    base = elf.sec[".eh_frame_hdr"][0]
    check(hdr[:4] == b"\x01\x1b\x03\x3b" and
          struct.unpack_from("<I", hdr, 8)[0] == len(fdes), "unwind index")
    idx = {base+dpc: base+df for dpc, df in struct.iter_unpack("<ii", hdr[12:]) if base+dpc in plan}
    check(idx.keys() == plan.keys(), "missing FDE")
    selected = {v: k for k, v in idx.items()}
    cursor = None
    ls = {}
    for row in reversed(fdes):
        pc = selected.get(row["fde"])
        if pc is None:
            if row["lsda"]:
                cursor = row["lsda"]
        else:
            n = len(templates[plan[pc][0]].lsda)
            if n:
                check(cursor is not None, "no following LSDA")
                cursor -= n
                ls[pc] = cursor
            else:
                ls[pc] = None
    return idx, ls


def unwind(elf, body, pc, fde, lsda, cies, personality, seen):
    obj, name = body.obj, body.name
    rels = list(obj.rels(".eh_frame"))
    eh = obj.get(".eh_frame")
    f, = [p-8 for p, _, sym, _ in rels if sym == ".text." + name]
    c = f+4-struct.unpack_from("<I", eh, f+4)[0]
    cf, ff = frame.record(eh, c), frame.record(eh, f)
    expect = [(f+8, 2, ".text."+name, 0)]
    if lsda:
        expect.insert(0, (c+19, 2, frame.DW, 0))
        expect.append((f+17, 2, ".gcc_except_table."+name, 0))
        check(list(obj.rels(".data."+frame.DW)) == [(0, 1, "rust_eh_personality", 0)],
              "unexpected personality")
    actual = [r for r in rels if c <= r[0] < c+len(cf) or f <= r[0] < f+len(ff)]
    check(actual == expect, "compiler unwind relocations")
    # No pointer to this CIE from a measured FDE is used for its location.
    options = {}
    for addr in cies:
        test = bytearray(cf)
        if lsda:
            struct.pack_into("<i", test, 19, personality-addr-19)
        if elf.va(".eh_frame", addr, len(test)) == test:
            options[addr] = {19: personality-addr-19} if lsda else {}
    cie = only(options, "nonunique CIE")
    if hex(cie) not in seen:
        seen[hex(cie)] = frame.comparison(cie, cf, elf.va(".eh_frame", cie, len(cf)), options[cie])
    fields = {4: fde+4-cie, 8: pc-fde-8}
    if lsda:
        fields[17] = lsda-fde-17
    return frame.comparison(fde, ff, elf.va(".eh_frame", fde, len(ff)), fields)


def place(body, pc, dest):
    out = bytearray(body.raw)
    for p, kind, sym, add in body.rels:
        k = role(sym)
        expected = 2 if k.startswith(".data.rel.ro.") else (
            9 if k in ("_rjem_sdallocx", "panic_in_cleanup", "unwrap_failed") else 4)
        check(kind == expected and add == -4,
              "unexpected text relocation")
        struct.pack_into("<i", out, p, dest[k]+add-pc-p)
    return bytes(out)


def validate_body(elf, body, pc, dest, lsda, ins):
    rows = []
    if lsda:
        table = elf.va(".gcc_except_table", lsda, len(body.lsda))
        frame.comparison(lsda, body.lsda, table, {})
        if table[:3] == b"\xff\xff\x01":
            pos, end = 4, 4 + table[3]
            check(end == len(table), "iterator call-site table")
            while pos < end:
                row = []
                for _ in range(4):
                    x, pos = uleb(table, pos, end)
                    row.append(x)
                lo, size, pad, action = row
                check(lo + size <= len(body.raw) and (not pad or pad in ins) and action == 0,
                      "iterator row")
                rows.append([lo, lo+size, pad, action])
        else:
            rows = frame.sites(table, len(body.raw), ins)
    fields, uses, calls = {}, [], set()
    for p, kind, sym, add in body.rels:
        k = role(sym)
        site = max(i for i in ins if i < p)
        op = ins[site]
        check(p+4 == min((i for i in ins if i > site), default=len(body.raw)), "field boundary")
        if op == "mov":
            loads = {b"\x4c\x8b\x3d": b"\x41\xff\xd7", b"\x48\x8b\x1d": b"\xff\xd3"}
            check(k == "_rjem_sdallocx" and body.raw[site:p] in loads, "allocator GOT load")
            call = loads[body.raw[site:p]]
            site = min(i for i in ins if i > site and body.raw.startswith(call, i))
            op = ins[site]
            check(op == "call", "indirect allocator transfer")
        check(op in ("call", "jmp") or op == "lea" and kind == 2, "transfer or data")
        if op == "call":
            calls.add(site)
        ret = min((i for i in ins if i > site), default=len(body.raw))
        hits = [i for i, (lo, hi, _, _) in enumerate(rows) if op == "call" and lo <= ret-1 < hi]
        uses.append([p, k, hex(dest[k]), site, op, hits[0] if hits else None])
        fields[p] = dest[k]+add-pc-p
    check({i for i, op in ins.items() if op == "call"} == calls, "unaccounted call")
    check({r[2] for r in rows if r[3]} ==
          {u[3] for u in uses if u[1] == "panic_in_cleanup"}, "cleanup panic pads")
    exact = elf.va(".text", pc, len(body.raw))
    frame.comparison(pc, body.raw, exact, fields)
    check(place(body, pc, dest) == exact, "text placement")
    # Relocation negatives change the inputs to the placer, not just its output.
    for k in {u[1] for u in uses}:
        check(place(body, pc, {**dest, k: dest[k]+1}) != exact, "undetected destination shift")
    check(body.accepts(exact) and not body.accepts(exact[:-1]), "text extent")
    return {"raw_equal": sum(x == y for x, y in zip(body.raw, exact)), "size": len(exact),
            "sha256": digest(exact), "edges": uses,
            "lsda": hex(lsda) if lsda else None, "sites": rows, "table": body.lsda.hex()}


def analyze(objects):
    raw = frame.NODE.read_bytes()
    check(digest(raw) == frame.SHA, "not #115")
    elf = frame.Elf(raw, 3)
    cies, fdes = eh_frame_records(raw)
    by_pc = {r["start"]: r for r in fdes}
    templates = extract(objects)
    b = Bindings(elf, by_pc)
    plan, details = bind(b, templates)
    check(not (set(plan) & set(b.ins)), "caller witness overlap")
    index, tables_at = tables(elf, plan, templates, fdes)
    # Freeze all emitted text first. No target operands enter the placer.
    predictions = {pc: place(templates[label], pc, {**b.slots, **local})
                   for pc, (label, local) in sorted(plan.items())}
    seen, out, offset = {}, {}, 0
    decoded = {k: disassemble(t.raw) for k, t in templates.items()}
    for a, (name, local) in sorted(plan.items()):
        t = templates[name]
        dest = {**b.slots, **local}
        r = by_pc[a]
        check((r["end"], r["fde"], r["lsda"]) == (a+len(t.raw), index[a], tables_at[a]),
              "prediction differs from FDE or LSDA")
        code = validate_body(elf, t, a, dest, tables_at[a], decoded[name])
        meta = unwind(elf, t, a, index[a], tables_at[a], cies, dest["rust_eh_personality"], seen)
        predicted = predictions[a]
        check(digest(predicted) == code["sha256"], "frozen prediction")
        out[hex(a)] = {"model": name, "start": a, "end": a+len(predicted),
                       "source_offset": offset, "source_body_sha256": digest(predicted),
                       "primary": a in PRIMARY, **code, "frame": meta}
        offset += len(predicted)
    # A second check of the guard assignments, outside the primary set.
    # Require a unique complete match among all five shape candidates for
    # each projected value. The blind assignment above used no such fields.
    for pc, (name, local) in plan.items():
        if name.startswith("guard"):
            choices = [int(k, 16) for k in details["guard_candidates"]]
            check([p for p in choices if place(templates[name], p, {**b.slots, **local}) ==
                   elf.va(".text", p, 171)] == [pc], "ambiguous guard assignment")
    controls = falsify(elf, by_pc, templates, plan, details, b.slots, objects)
    sources = [API, OPTIONS, SNAP, SHIM, PREV / "verify.py", Path("tools/fde_extents.py")]
    comparisons = {}
    for name, t in templates.items():
        comparisons[name] = {
            "object": list(t.key), "symbol": t.name, "text": t.raw.hex(), "rela": t.rels,
            "lsda": t.lsda.hex(),
        }
    results = {k: totals([v for v in out.values() if flag is None or v["primary"] == flag])
               for k, flag in [("primary", True), ("callees", False), ("all", None)]}
    results["common_cie_bytes"] = sum(v["placed_equal"] for v in seen.values())
    packed = b"".join(predictions.values())
    return packed, {
        "target_sha256": frame.SHA, "placed_sha256": digest(packed),
        "projected_api_sha256": digest(api_source(True, True).encode()),
        "inputs": {**{str(f): digest(f.read_bytes()) for f in sources},
                   "rows.rs": digest((HERE / "rows.rs").read_bytes())},
        "objects": {f"{n}/{p}": digest(v) for (n, p), v in objects.items()},
        "summary": results, "controls": controls, "bindings": details,
        "projections": comparisons, "shared_cies": seen, "bodies": out,
    }


def totals(records):
    return {
        "count": len(records), "raw_equal": sum(v["raw_equal"] for v in records),
        "placed_equal": sum(v["size"] for v in records),
        "fields": sum(len(v["edges"]) for v in records),
        "fde_bytes": sum(v["frame"]["placed_equal"] for v in records),
        "lsda_tables": sum(v["lsda"] is not None for v in records),
        "lsda_rows": sum(len(v["sites"]) for v in records),
        "lsda_bytes": sum(len(bytes.fromhex(v["table"])) for v in records),
        "residual_masks": [],
    }


def falsify(elf, by_pc, templates, plan, details, slots, objects):
    class Blinded(frame.Elf):
        def va(self, section, pc, size):
            masked = bytearray(super().va(section, pc, size))
            if section != ".text" or pc not in plan:
                return bytes(masked)
            if pc in PRIMARY:
                raise ValueError("primary read during prediction")
            # 202-byte vectors and 171-byte guard candidates are screened by
            # instruction shape. Poison every compiler field, even on them.
            model = templates[plan[pc][0]]
            check(size == len(model.raw), "partial read of comparison body")
            for offset in model.mask:
                masked[offset] ^= 0xff
            return bytes(masked)

    blind = Bindings(Blinded(elf.data, 3), by_pc)
    check(bind(blind, templates) == (plan, details), "operand-dependent prediction")
    changed = 0
    for pc, (model, local) in plan.items():
        t = templates[model]
        good = place(t, pc, {**slots, **local})
        for p, _, _, _ in t.rels:
            broken = bytearray(good)
            broken[p] ^= 1
            check(t.accepts(broken) and broken != good, "mask sensitivity")
            changed += 1
    # A matched size is insufficient. The 16-CGU
    # iterator traversal has a different block order from the 2-CGU copy.
    wrong = templates["map208"]
    helper, = [s.removeprefix(".text.") for p, _, s, _ in wrong.rels if p == 25]
    obj, = [o for (n, _), blob in objects.items() if n == 16
            for o in [frame.Elf(blob, 1)] if ".text."+helper in o.names]
    other = obj.get(".text."+helper)
    rels = list(obj.rels(".text."+helper))
    mask = {p+i for p, *_ in rels for i in range(4)}
    correct = elf.va(".text", slots["dying_next"], len(templates["dying_next"].raw))
    count = sum(i not in mask and x != y for i, (x, y) in enumerate(zip(correct, other)))
    check(len(other) == len(correct) and count > 0, "alternate iterator")
    rejected = {}
    for w in ("208", "200"):
        name = "map"+w
        pc, = [p for p, (key, _) in plan.items() if key == name]
        dest = {**slots, **plan[pc][1]}
        target = elf.va(".text", pc, 194)
        inline = templates["inlined"+w]
        check(place(inline, pc, dest) == target and inline.lsda != templates[name].lsda,
              "negative table control")
        opposite = "200" if w == "208" else "208"
        sibling, = [local for name2, local in plan.values() if name2 == "map"+opposite]
        for what in ("guard", "rows"):
            key = what+w
            alt = sibling[what+opposite]
            check(place(templates[name], pc, {**dest, key: alt}) != target, "wrong sibling")
            rejected[f"{hex(pc)}-{key}"] = hex(alt)
    # Independently corrupt a disjoint producer, a location descriptor
    # and the source path behind its relocated pointer. Bypass the outer
    # artifact digest so each inner check has to reject its own error.
    _, _, locations = details["linked_helpers"]["dying_next"]
    cases = [(0x4318ae, "L4 source location"),
             (0x22b6490+0x3c1, "edge outside FDE starts"),
             (int(locations[0][1], 16)+16, "location descriptor"),
             (int(locations[1][3], 16), "location path")]
    for bad, reason in cases:
        class Damaged(frame.Elf):
            def va(self, section, pc, size):
                blob = bytearray(super().va(section, pc, size))
                if pc <= bad < pc+size:
                    blob[bad-pc] ^= 1
                return bytes(blob)
        try:
            bind(Bindings(Damaged(elf.data, 3), by_pc), templates)
        except ValueError as exc:
            check(str(exc) == reason, f"unexpected rejection at {bad:#x}: {exc}")
        else:
            raise ValueError(f"corrupt witness accepted at {bad:#x}")
    return {
        "rejected_witnesses": cases,
        "blind_binding_repeat": True, "field_flips_hidden_by_mask_only_comparison": changed,
        "alternate_16_cgu_dying_next": {"raw": other.hex(), "rela": rels,
                                        "fixed_byte_differences": count},
        "wrong_siblings": rejected, "inline_map_code_equal_but_lsda_failed": 2,
        "truncated_bodies_rejected": len(plan),
    }


def layout_controls(work, result):
    evidence = {}
    for tag, levels in ((False, False), (True, False), (False, True)):
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            trial = build(Path(tmp), tag, levels, (16,))
        rejected = {}
        for data in trial.values():
            obj = frame.Elf(data, 1)
            for sec in obj.names:
                if not sec.startswith(".text._ZN4core3ptr") or "..OrderRow$LT$" not in sec:
                    continue
                if "..BookRows$LT$" in sec and obj.sec[sec][2] > 800:
                    name = "rows"+str(stride(sec))
                elif "..BookRows" not in sec and "alloc..vec..Vec" in sec:
                    name = "vec"+str(stride(sec))
                else:
                    continue
                raw = obj.get(sec)
                prior = rejected.setdefault(name, {"size": len(raw), "raw": raw.hex()})
                check(raw.hex() == prior["raw"], "distinct alternative compiler shapes")
                accepted = bytes.fromhex(result["projections"][name]["text"])
                if len(raw) == len(accepted):
                    fixed = [i for i, (x, y) in enumerate(zip(raw, accepted)) if x != y]
                    prior["different_offsets"] = fixed
                    check(tag and not levels and len(fixed) == (22 if name.startswith("rows") else 0),
                          "book order control")
                else:
                    check(not tag, "tag control")
        check(set(rejected) == {"rows208", "rows200", "vec208", "vec200"}, "negative projections")
        evidence[f"tag={tag},levels_first={levels}"] = {
            "api_sha256": digest(api_source(tag, levels).encode()), "shapes": rejected,
        }
    return evidence


def main():
    check(sys.argv[1:] in ([], ["--record"]), "usage: python3 -B replay.py [--record]")
    print("RE-009 #3910 snapshot placement | Linux x86-64 #115", frame.SHA, flush=True)
    ver = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860" in ver and
          "host: x86_64-unknown-linux-gnu" in ver, "requires Linux x86-64 Rust 1.95.0")
    print(ver.strip(), flush=True)
    print(subprocess.check_output(["objdump", "--version"], text=True).splitlines()[0],
          "Python", sys.version.split()[0], flush=True)
    work = Path("work/i3910-snapshot-placement")
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as one, tempfile.TemporaryDirectory(dir=work) as two:
        objects = build(Path(one))
        check(objects == build(Path(two)), "builds disagree")
        print("Two serial builds agree on", len(objects), "ET_REL objects", flush=True)
        packed, result = analyze(objects)
    result["controls"]["layouts"] = layout_controls(work, result)
    for case, row in result["controls"]["layouts"].items():
        print(case, {k: (v["size"], len(v["different_offsets"]) if "different_offsets" in v else None)
                     for k, v in sorted(row["shapes"].items())})
    data = json.dumps(result, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    output = HERE / "records.json"
    binary = HERE / "placed.bin"
    if sys.argv[1:]:
        binary.write_bytes(packed)
        output.write_bytes(data)
    check(binary.read_bytes() == packed and output.read_bytes() == data, "result drift")
    print("placed.bin sha256", digest(packed))
    print("records.json sha256", digest(data))
    print("Outside witness transfers", len(result["bindings"]["witness_edges"]),
          "alternate traversal fixed byte differences",
          result["controls"]["alternate_16_cgu_dying_next"]["fixed_byte_differences"])
    for p, rec in sorted(result["bodies"].items(), key=lambda item: int(item[0], 16)):
        print(p, rec["model"], "raw", rec["raw_equal"], "placed", rec["size"],
              "fields", len(rec["edges"]), "FDE", rec["frame"]["placed_equal"],
              "LSDA rows", len(rec["sites"]))
    print(json.dumps(result["summary"], sort_keys=True))
    print("PASS blinded predictions, byte flips, destination shifts, truncations, sibling swaps,",
          "alternate body and exception table controls")


if __name__ == "__main__":
    main()
