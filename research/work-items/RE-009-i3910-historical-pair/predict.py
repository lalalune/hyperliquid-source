"""Derive bindings using the blinded node and immutable compiler objects. No prior registration inputs."""
from collections import Counter
import struct

from witness import Blind, MD, PAIR, WI, check, frame, occurrences, one, sha

# Independent linked-code reference slices, also used by the snapshot cleanup study.
SLICES = [
    ("jemalloc-source-link", 84307, 165, 0x635de30, "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61"),
    ("std-vtable-link", 4788, 1439, 0x5cad7b0, "fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677"),
]
DIRECT = (0xc8, 0x132, 0x16c, 0x1bb, 0x299, 0x2ae, 0x343, 0x5f3, 0x729, 0x73e)


def fixed(v, model):
    slots = []
    for name, off, n, pc, digest in SLICES:
        path = WI / ("RE-002-node115-"+name) / "linked-code.bin"
        code = path.read_bytes()[off:off+n]
        check(sha(code) == digest and v.body(pc, n) == code and v.fdes[pc]["end"] == pc+n, name)
        slots.append(one((a for a, p in v.node.pointer.items() if p == pc), name+" slot"))
    free, personality = slots
    core = {}
    for off, sym in ((0x68b, "expect_failed"), (0x731, "panic_in_cleanup")):
        body = model.child(off)
        check(body.sym.endswith(sym), sym)
        pc = one(v.matches(body), "sysroot body")
        core[sym] = one(v.node.slots[pc], sym)
    mem = one(v.node.imports["memcmp"], "memcmp")
    resume = v.node.plt["_Unwind_Resume"]
    stub = v.read(".plt", resume, 6)
    jump = resume+6+struct.unpack_from("<i", stub, 2)[0]
    check(stub[:2] == b"\xff\x25" and [(kind, name, add) for p, kind, name, add in
          frame.Elf(v.data, 3).rels(".plt") if p == jump] == [(7, "_Unwind_Resume", 0)], "resume PLT")
    return dict(_rjem_sdallocx=free, memcmp=mem, _Unwind_Resume=resume, **core), personality


def constants(v, b, expect):
    """Solve both ambiguous literal copies from disjoint insertions bracketing this pair."""
    def data(off):
        obj, sec, pos, n, kind = b.build.find(b.name(off))
        check(kind == 1 and pos == 0 and n == len(obj.section(sec)), "complete constant")
        return obj, sec, obj.section(sec)

    _, _, text = data(0x679)
    obj, sec, desc = data(0x680)
    check(b.name(0x692) == b.name(0x679) and b.name(0x699) == b.name(0x680), "both failure paths")
    (p, (kind, sym, add)), = obj.relocations(sec).items()
    _, _, file_sec, begin, _ = obj.syms[sym]
    col = struct.unpack("<QQII", desc)
    path = obj.section(file_sec)[begin:begin+col[1]]
    check((p, kind, add) == (0, 1, 0) and col == (0, 24, 64, 17) and
          path == b"base/src/l1_map/entry.rs" and text == b"Out of bounds access", "entry constants")
    ro = v.secs[".rodata"]
    blob = v.read(".rodata", ro["address"], ro["size"])
    files, msgs = [[ro["address"]+i for i in occurrences(blob, x)] for x in (path, text)]
    rel = v.secs[".data.rel.ro"]
    descs = [a for a, dest in v.node.pointer.items() if dest in files and
             rel["address"] <= a < rel["address"]+rel["size"] and v.read(".data.rel.ro", a, 24) == desc]
    sites = {}
    for pc, n in ((0x2dbf410, 1493), (0x2dbf9f0, 1342), (0x2dc17f0, 1110), (0x2dc25d0, 1154), (0x2dc3900, 1242)):
        ins = v.decode(pc, n)
        hits = []
        for off, i in ins.items():
            if i.mnemonic != "lea" or i.size != 7 or i.address+7+i.disp not in msgs:
                continue
            j, k = ins[off+7], ins[off+19]
            msg, loc = i.address+7+i.disp, j.address+7+j.disp
            check(j.mnemonic == "lea" and j.size == 7 and loc in descs and k.bytes[:2] == b"\xff\x15"
                  and k.address+6+k.disp == expect, "external Location and expect call")
            hits.append((off, msg, loc))
        check(hits, "absent sibling literal")
        sites[hex(pc)] = hits
    msg, loc = one(((m, l) for g in sites.values() for _, m, l in g), "literal agreement")
    return {0x679: msg, 0x680: loc, 0x692: msg, 0x699: loc}, dict(
        siblings=sites, message=msgs, descriptors=sorted(descs), file=files,
        selected_path=hex(v.node.pointer[loc]), path=path.decode(), descriptor=desc.hex(), text=text.decode())


def producers(v, vectors):
    """Two L4 wrappers identify four workers. Their own vector drops assign the two strides."""
    found = {}
    for pc in (0x273bb10, 0x273bd20):
        ins = v.decode(pc, 521)
        for off, col in ((0xf6, 80), (0x14b, 45)):
            i = ins[off]
            loc = pc+off+7+i.disp
            check(i.mnemonic == "lea" and i.size == 7 and
                  v.read(".data.rel.ro", loc, 24) == struct.pack("<QQII", 0, 36, 51, col) and
                  v.read(".rodata", v.node.pointer[loc], 36) == b"info_server/src/save_l4_snapshots.rs",
                  "L4 producer source location")
        for off in (0x7f, 0x140):
            api = v.edge(pc, 521, off)
            dest, short, node, ring, it, vec = [v.edge(api, 2099, o)
                                                for o in (0x363, 0x37c, 0x3c0, 0x5b5, 0x6b9, 0x754)]
            w = one((k for k, pcs in vectors.items() if vec in pcs), "producer stride")
            check(v.edge(vec, 202, 0x2e) == v.edge(vec, 202, 0x8b) == node and
                  v.edge(short, 187, 0x2e) == vec, "worker recursive record and vector")
            row = found.setdefault(w, dict(workers=[], roles=(dest, short, node, ring, it, vec)))
            check(row["roles"] == (dest, short, node, ring, it, vec) and api not in row["workers"],
                  "different producers must agree within a stride")
            row["workers"].append(api)
    check(set(found) == {200, 208} and {g["roles"][0] for g in found.values()} == set(PAIR)
          and all(len(g["workers"]) == 2 for g in found.values()), "incoming pair")
    return found


def solve(v, b, alt, api, choices, incoming, vectors):
    edge = v.edge
    pc, short, record, ring, iterator, vec = api["roles"]
    check(incoming[pc] == sorted(x+0x363 for x in api["workers"]), "all incoming direct sites")
    check(b.name(0x132) == b.name(0x343) and iterator in choices[0x132] and ring in choices[0x2ae],
          "map and deque cleanup shapes")
    search = one(choices[0x16c], "binary search")
    # Each Vec collector must consume exactly the worker iterator on all four exits.
    collect = one((a for a in choices[0xc8] if {edge(a, 680, o) for o in
                   (0x202, 0x25b, 0x27a, 0x295)} == {iterator}), "tree to vector")
    # The opposite conversion cleans both the same deque and the same short value.
    builds = []
    for a in choices[0x1bb]:
        deque = edge(a, 431, 0x2c)
        row = edge(a, 431, 0x187)
        check(row == edge(a, 431, 0x19c), "conversion cleanup alias")
        if edge(row, 223, 0x3b) == short and edge(deque, 1172, 0x3c5) == edge(deque, 1172, 0x43b) == ring:
            builds.append(a)
    tree = one(builds, "deque to tree")
    # The pair drop in insert_mut is also used in the worker deque destructor.
    bucket = edge(ring, 341, 0xfc)
    check(bucket == edge(ring, 341, 0x12c) and
          edge(bucket, 40, 0x23, True) == edge(ring, 341, 0x7f) == edge(ring, 341, 0xbb), "bucket roles")
    insert = one((a for a in choices[0x299] if edge(a, 316, 0x129) == bucket), "ring insertion")
    bulk = edge(tree, 431, 0xeb)
    first, last = [edge(bulk, 3031, o) for o in (0xb85, 0x29f)]
    check(first == edge(bulk, 3031, 0xba1) and first != last, "bulk cleanup")
    vacant = one((a for a in choices[0x5f3] if edge(a, 521, 0x1c4) == first and
                  edge(a, 521, 0x1e2) == last), "tree vacant insertion")

    # Both Rust section targets are 952 B. Only the local one has no direct user outside the pair.
    possible = choices[0x729]
    check(possible == choices[0x73e] and len(possible) == 6 and b.child(0x729).obj is b.obj and
          b.child(0x73e).obj is not b.obj and {first, last, edge(ring, 341, 0x7f)} <= set(possible),
          "same-stride destructor shapes")
    local = one((a for a in possible if not incoming[a]), "local destructor")
    check(local == min(possible, key=lambda a: abs(a-pc)), "separate locality check")
    shared = edge(iterator, 194, 0x81)
    check(shared == edge(edge(iterator, 194, 0xaf), 171, 0x56) and shared in possible and shared != local,
          "iterator and its exceptional guard")
    # A second whole compilation tests the sharing hypothesis using exact, unstripped LLVM symbol identities.
    check(alt.name(0x73e) == alt.child(0x132).name(0x82) and alt.child(0x73e).raw == b.child(0x73e).raw and
          alt.raw == b.raw and alt.masks == b.masks and alt.child(0x132).raw == b.child(0x132).raw,
          "promoted alias in alternative partition")
    for copy in possible:
        calls = {edge(copy, 952, o) for o in (0x30a, 0x316, 0x39d)}
        vector = one(calls, "normal and exceptional vector roles")
        check(vector in vectors and edge(vector, 202, 0x2e) == edge(vector, 202, 0x8b) == record,
              "nested vector stride and recursive record")
    return dict(zip(DIRECT, (collect, iterator, search, tree, insert, ring, iterator, vacant, local, shared),
                    strict=True))


def apply(raw, fields):
    placed = bytearray(raw)
    for off, delta in fields.items():
        struct.pack_into("<i", placed, off, delta)
    return bytes(placed)


def unwind(v, pc, b, personality):
    cf, ff, table = b.metadata()
    fd, index = v.index[pc]
    # Only the following unmeasured FDE supplies a CIE backlink.
    cie = v.following+4-struct.unpack("<I", v.read(".eh_frame", v.following+4, 4))[0]
    eh = v.secs[".eh_frame_hdr"]["address"]
    check(fd == v.following - (2-PAIR.index(pc))*len(ff), "outside frame distance")
    return dict(cie=(cie, apply(cf, {19: personality-cie-19})),
                fde=(fd, apply(ff, {4: fd+4-cie, 8: pc-fd-8, 17: v.tables[pc]-fd-17})),
                lsda=(v.tables[pc], table), header=(index, struct.pack("<ii", pc-eh, fd-eh)))


def predict(v, models, alt):
    fixeds, personality = fixed(v, models[200])
    choices = {w: {o: v.matches(b.child(o)) for o in DIRECT} for w, b in models.items()}
    incoming = v.incoming(PAIR+tuple(x for g in choices.values() for x in g[0x729]))
    vectors = {w: v.matches(b.child(0x729).child(0x30b)) for w, b in models.items()}
    check(all(len(pcs) == 8 for pcs in vectors.values()) and not set(vectors[200]) & set(vectors[208]),
          "opposing vector shapes")
    api = producers(v, vectors)
    out = {}
    for w, b in models.items():
        pc = api[w]["roles"][0]
        code = solve(v, b, alt[w], api[w], choices[w], incoming, vectors[w])
        data, detail = constants(v, b, fixeds["expect_failed"])
        # Two disjoint L1Map insertions have the analogous cleanup pair. For each field,
        # both select the same unique nearest same-stride copy independently of sharing.
        peers = [(0x2dbe650, 1279, 0x4d7), (0x2dc17f0, 1110, 0x42e)]
        for off in (0x729, 0x73e):
            for start, n, p in peers:
                other = v.edge(start, n, p+off-0x729)
                distance = min(abs(other-x) for x in choices[w][off])
                check([x for x in choices[w][off] if abs(other-x) == distance] == [code[off]],
                      "neighbor cleanup disagreement")
        applied, fields = {}, []
        check(Counter(t for t, _, _ in b.rels.values()) == {2: 4, 4: 11, 9: 10}, "operand census")
        ins = {i.address: i for i in MD.disasm(b.raw, 0)}
        uw = unwind(v, pc, b, personality)
        rows = frame.sites(uw["lsda"][1], len(b.raw), ins)
        calls = []
        for off, (kind, _, add) in sorted(b.rels.items()):
            name = b.name(off)
            if off in code:
                check(f"Swap{w}" in name and kind == 4, "typed direct call")
                dest, options = code[off], choices[w][off]
            elif off in data:
                check(kind == 2, "constant reference")
                dest = data[off]
                options = detail["message" if off in (0x679, 0x692) else "descriptors"]
            else:
                tag = one((k for k in fixeds if name.endswith(k)), "fixed symbol")
                check(kind == (4 if tag == "_Unwind_Resume" else 9), "external reference")
                dest = fixeds[tag]
                options = [dest]
            check(dest in options, "unsupported choice")
            at = off - {2: 3, 4: 1, 9: 2}[kind]
            i = ins[at]
            check(i.mnemonic == ("lea" if kind == 2 else "call") and i.address+i.size == off+4,
                  "operand is not the decoded final dword")
            landing = None
            if kind != 2:
                calls.append(at)
                landing = next((j for j, (lo, hi, _, _) in enumerate(rows) if lo <= off+3 < hi), None)
            applied[off] = dest+add-pc-off
            fields.append(dict(offset=off, kind=kind, addend=add, width=4, name=name,
                               instruction=at, table_row=landing, choices=list(map(hex, options)),
                               selected=hex(dest), displacement=applied[off]))
        check(calls == [o for o, i in ins.items() if i.mnemonic == "call"] and len(calls) == 21,
              "unaccounted call")
        check(len(rows) == 11 and {pad for _, _, pad, a in rows if a == 1} ==
              {r["instruction"] for r in fields if r["name"].endswith("panic_in_cleanup")}, "action pads")
        out[pc] = dict(stride=w, fields=fields, body=apply(b.raw, applied), tables=uw, sites=rows)
    check(out[PAIR[0]]["tables"]["cie"] == out[PAIR[1]]["tables"]["cie"], "shared personality CIE")
    evidence = dict(witnesses=v.used, incoming={hex(p): list(map(hex, sites)) for p, sites in incoming.items()},
                    workers=api, vectors=vectors, constants=detail, fixed=fixeds, personality=personality,
                    hidden=v.hidden)
    return out, evidence

