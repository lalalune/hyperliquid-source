"""Resolve the three functions from Rust objects and a projection with both retry bodies and the gate absent."""
import json
import struct

from witness import Body, COPY, EXTENTS, GATE, MD, REMOVE, WI, check, frame, occurrences, one, refs, sha, uc


def apply(raw, fields):
    out = bytearray(raw)
    for off, disp in fields.items():
        struct.pack_into("<i", out, off, disp)
    return bytes(out)


def rel(v, pc, n, off):
    """One decoded PC-relative reference in a disjoint function."""
    i = v.decode(pc, n)[off]
    if i.bytes[0] in (0xe8, 0xe9) and i.size == 5:
        return v.edge(pc, n, off, i.mnemonic == "jmp")
    check(i.mnemonic in ("mov", "lea", "call") and "rip" in i.op_str and
          i.disp_size == 4 and i.disp_offset+4 == i.size, "RIP reference")
    dest = i.address+i.size+i.disp
    v.used[hex(pc)]["edges"][hex(off)] = [i.bytes.hex(), hex(dest)]
    return dest


def gather(v, pc, n, offsets):
    return tuple(rel(v, pc, n, o) for o in offsets)


def unique(v, pc):
    return one(v.node.slots[pc], "unique GOT slot")


def fixed(v, copy):
    # Exact source shapes of three target dependencies, not operands of the measured functions.
    funcs = {}
    for name, off, n, pc, digest in (
        ("jemalloc-source-link", 84307, 165, 0x635de30, "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61"),
        ("std-vtable-link", 4788, 1439, 0x5cad7b0, "fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677"),
        ("std-table-link", 24856, 540, 0x5c87d50, "677090dab02d8f4089593e314f7dfd16a4acf10c0866e469734fab4b365853bb"),
    ):
        path = WI / ("RE-002-node115-"+name) / "linked-code.bin"
        code = path.read_bytes()[off:off+n]
        check(sha(code) == digest and v.body(pc, n) == code and v.fdes[pc]["end"] == pc+n, name)
        funcs[name] = one((slot for slot, dest in v.node.pointer.items() if dest == pc), name)
    # A larger ThinLTO link supplies an alternative definition of the same mangled sysroot symbol.
    folder = WI / "RE-002-node115-thinlto-std-vendor-census"
    name = copy.name(0x43)
    check(name == copy.name(0x173) and name.endswith("3sys2fs4copy"), "copy symbol")
    row, = [r for r in json.loads((folder / "census.json").read_bytes())["records"] if r["symbol"] == name]
    n, off = row["end"]-row["start"], row["source_offset"]
    raw = (folder / "bodies.bin").read_bytes()[off:off+n]
    mask = [(r["offset"], r["width"]) for r in row["relocations"]]
    check(sha(raw) == row["source_body_sha256"] and n == 2052 and len(mask) == 42, "sysroot copy")
    pc = one((p for p in v.sizes[n] if uc.same_code(raw, mask, v.body(p, n))), "sysroot copy match")
    check(pc == row["start"], "sysroot copy registration")
    funcs["fs_copy"] = unique(v, pc)
    resume = v.node.plt["_Unwind_Resume"]
    stub = v.read(".plt", resume, 6)
    jump = resume+6+struct.unpack_from("<i", stub, 2)[0]
    check(stub[:2] == b"\xff\x25" and [(kind, name, add) for p, kind, name, add in
          frame.Elf(v.data, 3).rels(".plt") if p == jump] == [(7, "_Unwind_Resume", 0)], "resume PLT")
    funcs["resume"] = resume
    return funcs


def retry_roles(v, fixeds):
    # Same default slice, clock, diagnostic formatting sequence, sleep assertion and cleanup in three siblings.
    anchors = [
        (0x1560ff0, 682, [0x92, 0xa7, 0xc2, 0xd5, 0x1bd, 0x1d3, 0x1e9, 0x1f5, 0x209, 0x217, 0x259, 0x260, 0x270, 0x29f, 0x2a4]),
        (0x1561970, 562, [0x65, 0x7a, 0x95, 0xa5, 0x163, 0x179, 0x18d, 0x199, 0x1aa, 0x1b5, 0x1e3, 0x1ea, 0x1fa, 0x227, 0x22c]),
        (0x1561bb0, 850, [0xd6, 0xeb, 0x106, 0x126, 0x244, 0x25a, 0x270, 0x27c, 0x290, 0x29e, 0x2e1, 0x2e8, 0x2f8, 0x347, 0x34c]),
    ]
    names = "start end clock duration display debug anyhow template format message code location assert resume cleanup"
    roles = dict(zip(names.split(), one((gather(v, *a) for a in anchors), "three retries"), strict=True))
    check(roles["end"]-roles["start"] == 24 and
          struct.unpack("<ddd", v.read(".rodata", roles["start"], 24)) == (0.001, 0.05, 1.) and
          v.read(".rodata", roles["template"], 20) == b"\x14sleep_retry retried" and
          v.read(".rodata", roles["code"], 4) == struct.pack("<i", 4) and
          roles["clock"] == one(v.node.imports["clock_nanosleep"], "clock") and
          roles["resume"] == fixeds["resume"], "retry inputs")
    # A disjoint File::open error edge supplies the io::Error conversion.
    open_slot, conv = gather(v, 0x1501290, 203, [0x15, 0xbb])
    check(open_slot == unique(v, 0x5c9ca30), "open options")
    msg = roles["message"]
    bt = rel(v, conv, 100, 0x12)
    check(bt == rel(v, msg, 110, 0x18) and rel(v, msg, 110, 0x60) == fixeds["jemalloc-source-link"] and
          rel(v, msg, 110, 0x69) == rel(v, conv, 100, 0x59) == fixeds["resume"] and
          rel(v, conv, 100, 0x5e) == roles["cleanup"], "error wrappers")
    roles["io"] = conv
    # A checkpoint caller for each specialization, including byte lengths and the overrides.
    file_pred, dir_pred, literal, times, copy, display, fmt, owned = gather(
        v, 0x1505de0, 431, [0x24, 0xb6, 0xe3, 0xea, 0x106, 0x144, 0x196, 0x19f])
    check(copy == COPY and file_pred != dir_pred and v.read(".rodata", literal, 9) == b"copy_file" and
          struct.unpack("<ddd", v.read(".rodata", times, 24)) == (1., 5., 30.) and
          [display, fmt, owned] == [roles[k] for k in ("display", "format", "message")], "copy producer")
    directory, literal, remove = gather(v, 0x1698c00, 264, [0x3a, 0x4d, 0x5e])
    check(remove == REMOVE and v.read(".rodata", literal, 10) == b"remove_dir" and
          dir_pred == directory == rel(v, 0x15020f0, 210, 0x88), "remove producer")
    roles.update(is_dir=directory, remove_dir=literal, remove=remove, fs_copy=fixeds["fs_copy"])
    return roles


def gate_roles(v, roles, fixeds):
    # The getter reads byte 0x48 only after observing a zero Once word. The same four edges
    # appear in the following consumer and the two independent base predicates.
    config, vtable, location, force = one((gather(v, *a) for a in (
        (0x1564120, 253, [9, 0xc0, 0xc7, 0xd8]),
        (0x15474d0, 89, [5, 0x39, 0x40, 0x51]),
        (0x1568d80, 86, [5, 0x36, 0x3d, 0x4e]))), "three name predicates")
    signature = bytes.fromhex("8b435085c0")
    for pc, n, off in ((0x1564120, 253, 9), (0x15474d0, 89, 5), (0x1568d80, 86, 5)):
        code = v.body(pc, n)
        long = code[off+12:off+14] == b"\x0f\x85"
        pos = off+(18 if long else 14)
        check(code[off:off+3] == bytes.fromhex("488b1d") and code[off+7:off+12] == signature and
              (long or code[off+12] == 0x75) and code[pos:pos+4] == bytes.fromhex("0fb64348"),
              "AWS name fast path")
    # Other getters of that same cell can name another force table. In particular +0x18 is not +0x48.
    ctr = gather(v, 0x1562300, 213, [0x7, 0x92, 0x99, 0xaa])
    check(ctr[0] == config and ctr[1] != vtable and ctr[2] != location and ctr[3] == force and
          bytes.fromhex("4883c318") in v.body(0x1562300, 213), "other getter")
    caller = 0x5a07ec0
    check(gather(v, caller, 2140, [0x218, 0x31a]) == (config, unique(v, GATE)) and
          v.decode(caller, 2140)[0x30b].bytes == bytes.fromhex("0fb6b89a0b0000"), "gate producer")
    cell = v.node.pointer[config]
    check(v.node.pointer[cell] == 0x17785f0 and unique(v, cell) == config and
          [v.node.pointer[vtable+o] for o in (24, 32)] == [0x1774c80, 0x1774bf0], "config initializer and table")
    directory = v.node.pointer[roles["is_dir"]]
    state, mode, once, table, loc, call = one((gather(v, *a) for a in (
        (directory, 291, [0xa9, 0xcd, 0xe1, 0xe8, 0xef, 0x100]),
        (0x1563bc0, 336, [0x12, 0xf0, 0x106, 0x10d, 0x114, 0x125]),
        (0x1692ff0, 560, [0x6c, 0x1a3, 0x1b9, 0x1c0, 0x1c7, 0x1d8]))), "three argument-cell users")
    check(state == once == mode+24 and v.node.pointer[mode] == 0x1568de0 and
          force == call == fixeds["std-table-link"] and table != vtable and location != loc, "two statics")
    for va in (loc, location):
        size, line, col = struct.unpack("<QII", v.read(".data.rel.ro", va+8, 16))
        check((line, col) == (219, 20) and v.read(".rodata", v.node.pointer[va], size).endswith(
            b"library/std/src/sync/once.rs"), "force Location")
    for va in (table, vtable):
        check(v.read(".data.rel.ro", va, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0), "force table")
    roles.update(config=config, name_force=vtable, name_loc=location, mode=mode, state=state, once=call,
                 mode_force=table, mode_loc=loc, free=fixeds["jemalloc-source-link"])
    return ctr


def models(build):
    out = {}
    for pc, n in EXTENTS.items():
        ident = "7cleanup" if pc == GATE else "11sleep_retry"
        name = one((k for k in build.names if "5store"+ident in k and build.names[k][3] == n), "Rust body")
        out[pc] = Body(build, name)
    a, b, gate = out.values()
    check(gate.name(0xd2) == b.sym and gate.name(0x78) != gate.name(0x11b) and
          gate.name(0x71) != gate.name(0x114) and gate.name(0xf7) == gate.name(0x10d) == gate.name(0xe5) and
          "BUILD_MODE" in gate.name(0xf7) and "STATIC_CONFIG" in gate.name(0x12), "joined identities")
    check("is_dir" in gate.name(0xac) and "remove_dir_all_modern" in b.name(0x7e) and
          "copy" in a.name(0x43) and a.name(0x210) == b.name(0x2e2), "source roles")
    return out


def metadata(v, bodies, personality):
    out = {}
    for group in ((COPY, REMOVE), (GATE,)):
        pos, end, cie = v.layout[group[0]]
        for pc in group:
            b = bodies[pc]
            cf, ff, table = b.metadata()
            fd, row = v.index[pc]
            check(any((s, a, n) == (".eh_frame", fd, len(ff)) for s, a, n in v.hidden), "frame length")
            check(b.obj.frame(b.sec, 0)["range"] == len(b.raw), "object extent")
            base = v.secs[".eh_frame_hdr"]["address"]
            out[pc] = dict(cie=(cie, apply(cf, {19: personality-cie-19})),
                           fde=(fd, apply(ff, {4: fd+4-cie, 8: pc-fd-8, 17: pos-fd-17})),
                           lsda=(pos, table), index=(row, struct.pack("<ii", pc-base, fd-base)))
            pos += len(table)
        check(pos == end, "total aligned LSDA size")
    return out



ROLES = {
    COPY: "fs_copy io start end clock duration fs_copy io display debug anyhow template format message "
          "code location assert resume cleanup",
    REMOVE: "memcpy cstr nul remove_impl adapter allocating io start end clock duration memcpy cstr nul remove_impl "
            "io display debug anyhow template format message clock adapter duration allocating io code location "
            "assert resume cleanup",
    GATE: "config free name_force name_loc once is_dir remove_dir remove state mode state mode_force mode_loc "
          "once free resume",
}


def options(v, eng, b, off, role):
    kind, idx, add = b.rels[off]
    if role == "code":
        # Engine caps common four-byte literal scans at 200 entries. Enumerate every aligned copy.
        _, obj, sec, p, n, _ = eng.symbol(b.obj, idx)
        literal = obj.section(sec)[p:p+n]
        check(literal == struct.pack("<I", 4), "EINTR")
        sec = v.secs[".rodata"]
        lo, n = sec["address"], sec["size"]
        return [lo+i for i in occurrences(v.read(".rodata", lo, n), literal) if (lo+i) % 4 == 0]
    return sorted(x+4 for x in eng.values(b.obj, kind, idx, add))


def predict(v, build):
    bodies = models(build)
    fixeds = fixed(v, bodies[COPY])
    roles = retry_roles(v, fixeds)
    other = gate_roles(v, roles, fixeds)
    meta = metadata(v, bodies, fixeds["std-vtable-link"])
    engine = refs.deep.Placer(v.node, build)
    check(bodies[GATE].name(0xd2) == bodies[REMOVE].sym and not v.matches(bodies[REMOVE]),
          "callee is held out")
    plans, sets = {}, {}
    for pc, b in bodies.items():
        engine.home = (b.obj, b.sec, 0, pc)
        ins = list(MD.disasm(b.raw, 0))
        check(sum(i.size for i in ins) == len(b.raw), "complete compiler disassembly")
        symbols, fields, fills = {}, [], {}
        for off, role in zip(sorted(b.rels), ROLES[pc].split(), strict=True):
            kind, idx, add = b.rels[off]
            name = b.name(off)
            options_here = options(v, engine, b, off, role)
            if role not in roles:
                roles[role] = one(options_here, role)
            target = roles[role]
            # Writable cells have no content identity, the direct Rust callee is itself hidden.
            if role in ("config", "mode", "state", "remove"):
                check(not options_here, "unexpected blinded target")
                options_here = [target]
            check(target in options_here and sets.setdefault(role, options_here) == options_here, role)
            check(symbols.setdefault(name, target-add-4) == target-add-4, "same symbol different address")
            if kind == 9:
                check(target in v.node.pointer or any(target in slots for slots in v.node.imports.values()), "GOT")
            insn, = [i for i in ins if i.address+i.size == off+4]
            check((kind == 4 and insn.bytes[0] == 0xe8) or
                  ("rip" in insn.op_str and insn.disp_size == 4), "field kind")
            disp = target-pc-off-4
            fills[off] = disp
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=name,
                               role=role, instruction=insn.address, selected=target, displacement=disp))
        check(not v.matches(b), "unexpected outside twin")
        # The landing pads must point into the corresponding function. Compare sites with the node only later.
        cf = b.obj.frame(b.sec, 0)
        call_rows = []
        starts = {i.address for i in ins}
        for lo, length, pad, action in cf["sites"]:
            check(lo in starts and lo+length <= len(b.raw) and lo+length in starts|{len(b.raw)}
                  and (not pad or pad in starts), "LSDA bounds")
            call_rows.append([lo, length, pad, action])
        plans[pc] = dict(fields=fields, raw=b.raw, body=apply(b.raw, fills),
                         metadata=meta[pc], sites=call_rows, symbol=b.sym)
    check(roles["state"] == roles["mode"]+24 and roles["start"]+24 == roles["end"], "section addends")
    check(roles["remove_impl"] in v.fdes and v.node.pointer[roles["is_dir"]] in v.fdes, "outside FDEs")
    incoming = v.incoming(EXTENTS)
    check(incoming[COPY] == [0x1505ee6] and 0x1698c5e in incoming[REMOVE] and len(incoming[REMOVE]) == 13
          and not incoming[GATE], "direct users outside these bodies")
    info = dict(incoming=incoming, hidden=v.hidden, choices=sets, witnesses=v.used, roles=roles, fixed=fixeds, other_getter=other)
    return plans, info

