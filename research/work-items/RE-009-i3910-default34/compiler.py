"""Capture the independent Rust link, or replay its paired functions and tables."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items")
OLD = BASE / "RE-002-node115-revm-bytecode-default"
INDIRECT = BASE / "RE-009-i3910-indirect-fp"
sys.path[:0] = ["tools", str(INDIRECT)]
import flow as f  # noqa: E402
from flow import require, sha, via_rip  # noqa: E402
from byte_progress import compare_data  # noqa: E402

LINK = "e6482a03b677bddc362dfe74d4c4c5c0c989a01625d9f3f0866b8bc522612f50"
OBJECT = "538da447ab3ba64ed64ec75196aab5750a63b8e7cdd50592d6c7cd72f30e7d80"
CELL_NAME = "_ZN13revm_bytecode8bytecode8Bytecode11default_ref7DEFAULT"
DEC, CELL = 0x3916520, 0x64FDFC0
INIT, ONCE, CALLBACK, SHIM = 0x435059C, 0x5C87D50, 0x4350040, 0x43543A0
INNER, SET, COPY, CLEAN = 0x4350673, 0x434FFF0, 0x43544E0, 0x4357B90
OUTER, HASH, STATIC = 0x6487598, 0x6487688, 0x6485430
TABLES = {OUTER: (SHIM, CALLBACK), HASH: (COPY, SET),
          STATIC: (0x43BDFD0, 0x161BE20, 0x161BD80, 0x43BDFF0, 0x43BDFC0)}
SOURCES = {INIT: 8, CALLBACK: 5, SHIM: 14, INNER: 10, SET: 3, COPY: 12, CLEAN: 16,
           0x43BDFC0: 19, 0x43BDFD0: 20, 0x43BDFF0: 22}
TABLE_SEC = {OUTER: 31, HASH: 35, STATIC: 28}
PANICS = {0x1680C10: 0x186, 0x141E251: 0x1B2, 0x1680E80: 0x1FA, 0x1680CAB: 0x202}
CELL_RAW = struct.pack("<QII", 0, 3, 0)


def dump(x):
    return (json.dumps(x, indent=2) + "\n").encode()


def frame(rec):
    return {k: rec[k].hex() if isinstance(rec[k], bytes) else rec[k] for k in f.u.FIELDS}


def fields(code):
    """Full external PC-relative branch and RIP operand census, no local branches."""
    out = {}
    start, end = code[0].address, f.end(code[-1])
    for i in code:
        if via_rip(i) is not None:
            d = i.disp_offset
            require(i.disp_size == 4, "RIP width")
        elif (i.mnemonic in ("call", "jmp") and i.operands[0].type == f.IMM
              and not start <= i.operands[0].imm < end):
            d = i.imm_offset
            require(i.imm_size == 4, "branch width")
        else:
            continue
        require(d > 0 and d + 4 <= i.size, "complete field")
        out[i.address - start + d] = i
    return out


def normalized(raw, offsets):
    result = bytearray(raw)
    for k in offsets:
        result[k:k + 4] = bytes(4)
    return result


def resume(image, decoder, pc):
    p = image._offset(".plt", pc)
    i = next(decoder.disasm(image.data[p:p+16], pc, 1))
    require(i.mnemonic == "jmp", "PLT jump")
    rel = image.secs[".rela.plt"]
    reloc = image.data[rel["offset"]:rel["offset"]+rel["size"]]
    info, = [info for k, info, add in struct.iter_unpack("<QQq", reloc)
             if k == via_rip(i) and add == 0]
    name, _, _ = list(image._symtab(".dynsym", ".dynstr"))[info >> 32]
    require((info & 0xffffffff, name) == (7, "_Unwind_Resume"), "resume import")
    return dict(plt=hex(pc), slot=hex(via_rip(i)), symbol=name)


def capture(elf):
    """Only independently compiled ELF inputs, no target name or address lookup."""
    image = f.u.Image(elf)
    decoder = f.cs.Cs(f.cs.CS_ARCH_X86, f.cs.CS_MODE_64)
    decoder.detail = True
    slots, saved = {}, {}
    sym = list(image._symtab(".dynsym", ".dynstr"))
    dy = image.secs[".rela.dyn"]
    for p, info, add in struct.iter_unpack("<QQq", elf[dy["offset"]:dy["offset"] + dy["size"]]):
        if info == 8:
            slots[p] = add
        elif (info & 0xffffffff) == 6:
            slots[p] = sym[info >> 32][0]

    def ptr(p):
        saved[p] = slots[p]
        return slots[p]

    def read(name, a, n):
        pos = image._offset(name, a)
        require(image._offset(name, a+n-1) == pos+n-1, "native data range")
        return elf[pos:pos+n]

    def at(pc):
        return next(decoder.disasm(image.body(pc, 15), pc, 1))

    def edge(pc):
        i = at(pc)
        if i.operands[0].type == f.IMM:
            return i.operands[0].imm
        loc = via_rip(i)
        return loc if i.mnemonic in ("lea", "movups") else ptr(loc)

    root, = [p for p, name in image.names.items() if name.startswith("_ZN4uses3run17")]
    cell, = {edge(root + k) for k in (0x2AA, 0x319, 0x416, 0x44B)}
    require(image.names[cell].startswith(CELL_NAME), "shared DEFAULT")
    init, = {edge(root + k) for k in (0x41D, 0x452)}
    once = edge(init + 0x3A)
    outer = edge(init + 0x29)
    shim, callback = ptr(outer+24), ptr(outer+32)
    require(edge(shim + 11) == callback, "FnOnce shim")
    inner = edge(callback + 0x19E)
    require(edge(inner + 0x3E) == once, "shared native futex")
    nested, static = edge(inner + 0x2D), edge(callback + 0x20)
    functions = [init, once, shim, callback, inner, ptr(nested+24), ptr(nested+32),
                 edge(callback + 0x210)]
    functions.extend(ptr(static+k) for k in range(0, 40, 8))
    functions.extend(edge(callback+k) for k in PANICS.values())
    require(len(set(functions)) == len(functions) == 17, "linked callees")

    def body(a):
        raw = image.body(a, image.fdes[a]["end"]-a)
        return dict(start=a, symbol=image.names[a], raw=raw.hex(), sha256=sha(raw),
                    frame=frame(image.frame(a)))

    for pc in functions:
        raw = image.body(pc, image.fdes[pc]["end"]-pc)
        for i in fields(list(decoder.disasm(raw, pc))).values():
            pos = via_rip(i)
            if pos in slots and i.mnemonic != "lea":
                ptr(pos)

    locations = []
    for a in sorted({edge(init+0x30), edge(callback+0x17F), edge(callback+0x1EE),
                     edge(ptr(nested+32)+0x3D)}):
        raw = read(".data.rel.ro", a, 24)
        locations.append([a, raw.hex(), read(".rodata", ptr(a), int.from_bytes(raw[8:16], "little")).hex()])
    constants = [[a, read(".rodata", a, n).hex()] for a, n in
                 [(edge(callback+0x2C), 1), (edge(callback+0x6C), 32), (edge(callback+0x1E7), 60)]]
    return dict(elf_sha256=sha(elf), root=body(root), cell=[cell, image.names[cell],
                read(".data", cell, 16).hex()], functions=[body(a) for a in functions],
                tables=[[a, read(".data.rel.ro", a, 40).hex()] for a in (outer, nested, static)],
                constants=constants, locations=locations,
                resume=resume(image, decoder, edge(callback+0x218)),
                allocator=image.names[edge(callback+0x115)], slots=sorted([a, v] for a, v in saved.items()))


def compare_native(path):
    probe = Path(path) / "release"
    raw = (probe / "revm_bytecode_default_probe").read_bytes()
    path, = (probe / "deps").glob("revm_bytecode_default_probe-*.uses-*.uses.*-cgu.0.rcgu.o.rcgu.o")
    require(path.read_bytes() == (HERE / "compiler.bin").read_bytes(), "compiler object drift")
    require(dump(capture(raw)) == (HERE / "link.json").read_bytes(), "linked evidence drift")
    print("reproduced", sha(raw), sha(path.read_bytes()))


def predict(e, text, base, ranges):
    """No target table, .rela.dyn, symbols or guessed callback addresses are inputs."""
    def code(a, n):
        require(base <= a and a+n <= base+len(text), "text-only prediction")
        return text[a-base:a-base+n]

    def candidates(sec):
        raw = e.section(sec)
        fields = e.relocations(sec)
        require(all(r[0] in (2, 4, 9) and raw[k:k+4] == bytes(4)
                    for k, r in fields.items()), "ordinary compiler displacements")
        same = [a for a, n in ranges if n == len(raw)]
        hits = sorted(a for a in same if normalized(code(a, len(raw)), fields) == raw)
        return dict(extent=len(raw), fields=list(fields), same_size=len(same), matching=hits)

    def reference(section, off, kind, addend):
        ty, sym, delta = e.relocations(section)[off]
        _, _, sec, pos, _ = e.syms[sym]
        require((ty, delta, pos) == (kind, addend, 0), "compiler symbol edge")
        return sec

    # The only starting point is the decoder itself, whose adapter call was placed earlier.
    section, = [s for names, s, _, n in e.functions()
                if n == 69 and any("OnceLock" in n and "initialize" in n for n in names)]
    call = code(DEC+0x2D1, 5)
    require(call[0] == 0xE8, "adapter call")
    adapter = DEC+0x2D6 + int.from_bytes(call[1:], "little", signed=True)
    adapters = candidates(section)
    require(adapter in adapters["matching"], "compatible adapter")
    table = reference(section, 44, 2, -4)
    address = adapter+48 + int.from_bytes(code(adapter+44, 4), "little", signed=True)
    require(e.section_name(table).startswith(".data.rel.ro.") and
            len(e.section(table)) == 40 and set(e.relocations(table)) == {24, 32}, "whole compiler table")
    shim, callback = [reference(table, k, 1, 0) for k in (24, 32)]
    require(reference(shim, 12, 4, -4) == callback, "compiler thunk identity")
    initializers = candidates(callback)
    require(len(initializers["matching"]) == 1, "unique initializer")
    dest, = initializers["matching"]
    thunks = candidates(shim)
    thunks["calls_initializer"] = [a for a in thunks["matching"]
                                   if a+16 + int.from_bytes(code(a+12, 4), "little", signed=True) == dest]
    require(len(thunks["calls_initializer"]) == 1, "unique thunk by call")
    predicted = [dict(offset=k, width=8, kind=8, addend=v)
                 for k, v in ((24, thunks["calls_initializer"][0]), (32, dest))]
    return dict(start=address, adapter=adapter, compiler_section=table, compiler_offset=e.sh[table][4],
                compiler_name=e.section_name(table), raw=e.section(table).hex(), adapters=adapters,
                initializers=initializers, thunks=thunks, relocations=predicted)


def compare_prediction(proof, target, slots):
    address = proof["start"]
    report = compare_data(bytes.fromhex(proof["raw"]), target, proof["relocations"], slots, address)
    require(report["raw_equal"] and report["non_relocation_bytes"] == 24, "outer table bytes")
    return report


def compiled(binary):
    obj = (HERE / "compiler.bin").read_bytes()
    require(sha(obj) == OBJECT, "compiler object")
    e = f.u.Object(obj)
    text = binary.image.secs[".text"]
    start, length = text["address"], text["size"]
    proof = predict(e, binary.read(".text", start, length), start,
                    [(a, r["end"]-a) for a, r in binary.image.fdes.items()])
    # Only after both predictions, compare against actual loader entries and file bytes.
    require((proof["start"], proof["adapter"], proof["compiler_section"]) == (OUTER, INIT, 31),
            "placed outer table")
    proof["comparison"] = compare_prediction(proof, binary.read(".data.rel.ro", OUTER, 40), binary.rela)
    require([r["addend"] for r in proof["relocations"]] == list(TABLES[OUTER]), "callback targets")
    return e, proof


def paired(binary, e, m):
    require(m["elf_sha256"] == LINK, "compiler link")
    native_order = [INIT, ONCE, SHIM, CALLBACK, INNER, COPY, SET, CLEAN, *TABLES[STATIC], *PANICS]
    rows = dict(zip(native_order, m["functions"], strict=True))
    sym = {a: r["start"] for a, r in rows.items()}
    native_slots = dict(m["slots"])
    require(len(set(sym.values())) == 17 and len(native_slots) == len(m["slots"]), "link identity")
    seen, pair, raw, frames = {}, {}, {}, []
    for a, r in [*rows.items(), (0, m["root"])]:
        data = bytes.fromhex(r["raw"])
        require(sha(data) == r["sha256"], "compiler body digest")
        code = list(binary.decoder.disasm(data, r["start"]))
        require(f.end(code[-1]) == r["start"] + len(data), "linked function extent")
        seen[a] = {i.address-r["start"]: i for i in code}
        if not a:
            continue
        target = binary.decode(a)
        pair[a] = {i.address-a: i for i in target}
        body = binary.image.body(a, f.end(target[-1])-a)
        mask = fields(code)
        require(len(data) == len(body) and list(fields(target)) == list(mask)
                and normalized(data, mask) == normalized(body, mask), f"function {a:#x}")
        target_frame = binary.image.frame(a)
        require(dump(frame(target_frame)) == dump(r["frame"]), "CIE, FDE and LSDA")
        if a in SOURCES:
            s = SOURCES[a]
            require(any(r["symbol"] in names and (sec, pos, size) == (s, 0, len(data))
                        for names, sec, pos, size in e.functions()), "unlinked identity")
            require(list(e.relocations(s)) == list(mask) and e.section(s) == normalized(body, mask)
                    and not f.u.differences(e.frame(s, 0), target_frame), "unlinked bytes and frame")
        raw[a] = data
        frames.append(dict(start=hex(a), linked=hex(r["start"]), size=len(body),
                           linked_sha256=r["sha256"], target_sha256=sha(body),
                           linked_equal=sum(x == y for x, y in zip(body, data)),
                           outside=len(body)-4*len(mask), offsets=list(mask),
                           fde=target_frame["fde"], cie=target_frame["cie_va"],
                           lsda=target_frame["lsda_va"], sites=target_frame["sites"]))
    prior = json.loads((OLD / "census.json").read_text())
    record, = [r for r in prior["records"] if r["start"] == CALLBACK]
    require(prior["target_sha256"] == f.u.SHA256 and
            record["symbol"] == rows[CALLBACK]["symbol"] and
            sha(e.section(5)) == record["source_body_sha256"] and
            e.section(5) == (OLD / "bodies.bin").read_bytes()[:547], "old compiler agreement")
    require([(k, t, v) for k, (t, _, v) in e.relocations(5).items()] ==
            [(r["offset"], r["kind"], r["addend"]) for r in record["relocations"]], "old fields")

    def address(i, native):
        if i.operands[0].type == f.IMM:
            return i.operands[0].imm
        p = via_rip(i)
        require(p is not None, "expected direct or RIP-relative address")
        if i.mnemonic in ("movups", "lea"):
            return p
        return native_slots[p] if native else binary.rela[p][1]

    cell, name, file_bytes = m["cell"]
    require(name.startswith(CELL_NAME) and bytes.fromhex(file_bytes) == CELL_RAW
            and binary.read(".data", CELL, 16) == CELL_RAW
            and all(CELL+k not in binary.rela for k in range(16)), "DEFAULT image")
    for off in (0x2AA, 0x319, 0x416, 0x44B):
        require(address(seen[0][off], True) == cell, "Rust cell user")
    for off in (0x41D, 0x452):
        require(address(seen[0][off], True) == sym[INIT], "Rust cold call")
    slots = []
    for (t, values), (pc, blob) in zip(TABLES.items(), m["tables"], strict=True):
        sec = TABLE_SEC[t]
        require(bytes.fromhex(blob) == e.section(sec) == binary.read(".data.rel.ro", t, 40),
                "vtable image")
        offsets = list(range(40-8*len(values), 40, 8))
        require(list(e.relocations(sec)) == offsets ==
                [o for o in range(40) if t+o in binary.rela], "complete dispatch table")
        for off, target in zip(offsets, values):
            kind, idx, add = e.relocations(sec)[off]
            require((kind, add) == (1, 0) and e.symbol(idx) == rows[target]["symbol"] and
                    native_slots[pc+off] == sym[target] and binary.rela[t+off] == (8, target),
                    "object, link and node method")
            slots.append(dict(table=hex(t), offset=off, target=hex(target), linked=hex(sym[target]),
                              symbol=e.symbol(idx)))
        sym[t] = pc
    constants = []
    for a, (p, v) in zip((0x4376FD, 0x4585A0, 0x7CB40E), m["constants"], strict=True):
        data = bytes.fromhex(v)
        require(data == binary.read(".rodata", a, len(data)), "constant")
        sym[a] = p
        constants.append(dict(address=hex(a), raw=v))
    sym[0x4585B0] = sym[0x4585A0]+16
    locations = []
    for a, (p, v, name) in zip((0x64874B8, 0x64876D8, 0x64876F0, 0x6487BA0), m["locations"], strict=True):
        loc = bytes.fromhex(v)
        _, n, line, column = struct.unpack("<QQII", loc)
        ty, path = binary.rela[a]
        require(ty == 8 and loc == binary.read(".data.rel.ro", a, 24) and
                bytes.fromhex(name) == binary.read(".rodata", path, n), "Location")
        locations.append(dict(address=hex(a), path=bytes.fromhex(name).decode(), line=line, column=column))
        sym[a] = p
    refs = {}
    for a, uses in {INIT: {0x29: OUTER, 0x30: 0x64874B8, 0x3A: ONCE}, SHIM: {0xB: CALLBACK},
                    INNER: {0x2D: HASH, 0x34: 0x64874B8, 0x3E: ONCE},
                    CALLBACK: {0x20: STATIC, 0x2C: 0x4376FD, 0x60: 0x4585B0, 0x6C: 0x4585A0,
                               0x17F: 0x64876D8, 0x19E: INNER, 0x1E7: 0x7CB40E,
                               0x1EE: 0x6487BA0, 0x21D: 0x1680CAB, 0x210: CLEAN,
                               **{off: pc for pc, off in PANICS.items()}},
                    0x43BDFD0: {0x13: STATIC}}.items():
        for off, dest in uses.items():
            require(address(seen[a][off], True) == sym[dest] and
                    address(pair[a][off], False) == dest, "linked edge")
            refs[f"{a:#x}+{off:#x}"] = hex(dest)
    require(sum(k.startswith(hex(CALLBACK)+"+") for k in refs) == 14, "reference census")
    unwind = resume(binary.image, binary.decoder, address(pair[CALLBACK][0x218], False))
    require(m["resume"]["symbol"] == unwind["symbol"] and
            int(m["resume"]["plt"], 16) == address(seen[CALLBACK][0x218], True)
            and m["allocator"] == "_rjem_je_malloc", "two boundary references")
    return dict(frames=frames, slots=slots, locations=locations, constants=constants, resume=unwind,
                linked_edges=refs, outer_callback_open=["+0x115 allocator ABI", "+0x218 unwind import"])
