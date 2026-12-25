"""RE-007 #3916. Check close valuation through both entries to the residual."""
from collections import Counter
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from payment import MOVE, bodies, decode, elf, need, paths
import convert
import link
import events
import guard
import price
from share import FIELDS
from price import block


def check(ops, verbose=False):
    (left, xs), (right, ys) = [paths(code, i, arm="close") for i, code in enumerate(ops)]
    totals = Counter()
    for (a, out, route), (b, expect, via) in zip(left, right, strict=True):
        need(a == b, "branch expressions")
        need(out == expect, "store, report or result")
        arm = "share" if 0xf9 in via else "cost" if 0x390 in via else "reject"
        need((0xf9 in route, 0x39c in route) == (arm == "share", arm == "cost"), "arm")
        trace = tuple(e[1] for e in out if e[0] == "report")
        cleared = ("row", 8, 8, 0) in out
        totals[arm, len(trace), cleared] += 1
        if arm == "reject":
            need(out == (("out", 0, 4, 2),), "only tag")
        else:
            need(out[-1][0] == "remaining", "residual join")
    if verbose:
        print("paths",sum(totals.values()),"by arm, reports and clear",sorted(totals.items()))
        for code, pcs in zip(ops,(xs,ys)):
            pcs = pcs - {0xf9}
            print("integer instructions",len(pcs),sum(code[pc].size for pc in pcs))
    return totals


def cross(ops):
    for code in ops:
        block(code, 0x29, 0x2d, "seto bpl")
        block(code, 0x36, 0x55, "test r15, r15", "sets al", "setg r10b", "sub r10b, al",
              "test rbx, rbx", "sets al", "setg r11b", "sub r11b, al", "cmp r10b, r11b",
              "je 0x5d")
        block(code, 0x5d, 0x66, "cmp dword ptr [rsi], 1", "jne 0x1ae")
    (left, _), (right, _) = [paths(code, i, arm="plain") for i,code in enumerate(ops)]
    counts = Counter()
    for (a, out, _), (b, expect, _) in zip(left, right, strict=True):
        need(a == b and out == expect, "cross expressions")
        over = a[0][1]
        reject = out[-1] == ("out", 0, 4, 2)
        trace = [e[1] for e in out if e[0] == "report"]
        if over:
            need(trace[:2] == [events.CHANGE, events.SIZE], "double report")
        need((events.SIZE in trace) == (events.CHANGE in trace) == over, "size reports")
        need([e[1] for e in out if e[0] == "row"] ==
             ([40,16] if a[1][1] else [40,32,16]), "field order")
        if reject:
            need([e for e in out if e[0] == "out"] == [("out",0,4,2)], "tag")
        counts[over, reject, len(trace)] += 1
    need(sum(counts.values()) == 16, "cross paths")
    return counts


def allocation(row, raw, t):
    _, code, refs, _, data = row
    obj = ELFFile(BytesIO(data))
    table = obj.get_section_by_name(".symtab")
    x, y = decode(code), decode(raw)
    intervals = [(0xf9, 0x181, 0xf9), (0x224, 0x24f, 0x220)]
    fields = {pc-MOVE: (va, size) for _, pc, va, size in FIELDS}
    relas = {r["offset"]: r for r in refs}
    found = set()
    for start, end, base in intervals:
        a, b = start, base
        while a < end:
            i, j = x[a], y[b]
            need(i.mnemonic == j.mnemonic and i.size == j.size, "instruction")
            if b in fields:
                va, size = fields[b]
                r = relas[a+i.size-4]
                need((r["kind"],r["width"],r["addend"]) == (2,4,-4), "R_X86_64_PC32")
                sym, = table.get_symbol_by_name(r["symbol"])
                off = sym["st_value"]
                literal = obj.get_section(sym["st_shndx"]).data()[off:off+size]
                need(literal == elf.rodata(t,va,size), "data")
                need("rip" in i.op_str and i.bytes[:-4] == j.bytes[:-4] and i.disp == 0, "load")
                need(MOVE+b+j.size+j.disp == va, "destination")
                found.add(b)
                print("constant",hex(a),hex(MOVE+b),hex(va),literal.hex())
            elif i.mnemonic.startswith("j"):
                need(i.bytes[:-4] == j.bytes[:-4] and i.imm_size == 4, "jump")
                need((i.operands[0].imm,j.operands[0].imm) in ((0x224,0x220),(0x234,0x230)),
                     "successor")
                print("edge",hex(a),hex(MOVE+b),i.bytes.hex(),j.bytes.hex())
            else:
                need(i.bytes == j.bytes, "allocation instruction bytes")
            a += i.size
            b += j.size
        need(a == end, "end")
        first, second = code[start:end],raw[base:b]
        print("allocation",hex(start),hex(MOVE+base),len(first),"raw",
              sum(i==j for i,j in zip(first,second)))
    need(found == set(fields), "six loads")
    need(y[0x134].op_str == "r13, 0x7fffffffffffffff", "positive saturation bound")


def panics(row, raw, t, dyn, *, share_credit=False, offsets=None):
    _, code, refs, _, data = row
    obj = ELFFile(BytesIO(data))
    x, y = decode(code), decode(raw)
    by_offset = {r["offset"]:r for r in refs}
    used = set()
    fee, close = (0x581, 0xcc3) if share_credit else (0x584, 0xce0)
    if offsets is not None:
        need(share_credit, "unexpected panic offsets")
        fee, close = offsets
    for left, right, loc, line in [(fee, 0x522, 0x648ba38, 847), (close, 0xcd0, 0x648b9f0, 848)]:
        placed = bytearray(code[left:left+37])
        fields = []
        for off, dest in [(0, 0x7d3212), (7, 0x648c598), (14, loc), (31, 0x64df6a0)]:
            i, j = x[left+off], y[right+off]
            need(i.mnemonic == j.mnemonic == ("call" if off == 31 else "lea"), "panic operand")
            p = off+i.size-4
            r = by_offset[left+p]
            used.add(left+p)
            fields.append(r["symbol"])
            need((r["kind"], r["width"], r["addend"]) == (9 if off == 31 else 2,4,-4), "RELA")
            need(i.disp == 0 and MOVE+j.address+j.size+j.disp == dest, "placement")
            struct.pack_into("<i", placed, p, dest-MOVE-right-p-4)
        msg, vt, site, call = fields
        need(obj.get_section_by_name(msg).data() == elf.rodata(t,0x7d3212,43), "panic message")
        section = obj.get_section_by_name(vt)
        need(section.data() == elf.rodata(t,0x648c598,32) == struct.pack("<4Q",0,0,1,0), "ZST")
        (at, sym), = events.pointers(obj, section)
        need(at == 24 and "TryFromIntError" in sym and "Debug3fmt" in sym, "Debug")
        need(dyn[0x648c598+24] == 0x43cce10 and dyn[0x64df6a0] == 0x1680c30 and
             "unwrap_failed" in call, "panic targets")
        sec = obj.get_section_by_name(site)
        r, = obj.get_section_by_name(".rela"+site).iter_relocations()
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        begin = sym["st_value"] + r["r_addend"]
        n, src_line, col = struct.unpack_from("<QII",sec.data(),8)
        name = obj.get_section(sym["st_shndx"]).data()[begin:begin+n]
        need((r["r_offset"],r["r_info_type"]) == (0,1) and name.endswith(b"/math.rs"), "Location")
        need(elf.rodata(t,dyn[loc],18) == b"l1/src/qtys/mod.rs" and
             elf.rodata(t,loc+8,16) == struct.pack("<QII",18,line,1), "target Location")
        target = raw[right:right+37]
        diff = [i for i,(a,b) in enumerate(zip(placed,target,strict=True)) if a != b]
        if share_credit:
            need(not diff and placed[25] == 0x1f, "placed panic")
            print("raw equal", sum(a == b for a, b in zip(code[left:left+37], target)),
                  "placed", placed.hex())
        else:
            need(diff == [25] and (placed[25],target[25]) == (0x17,0x1f), "panic scratch slot")
        print("panic",hex(left),hex(MOVE+right),"source",src_line,col,"target",line,1,
              "unplaced",code[left:left+37].hex(),"target",target.hex(),"placed diff",diff)
    if share_credit:
        return used
    # events.callers and allocation checked the referents of the other fields.
    for left, _, _ in events.EDGES[MOVE]:
        branch = {0x1d4:"jno",0x27d:"jno",0x1b1:"jne"}.get(left,"jo")
        load, call = events.edge(x,left,branch)
        used.update((load.address+3,call.address+2))
    used.update((0x107,0x10f,0x15c,0x16e,0x22c,0x23d))
    need(used == set(by_offset) and len(refs) == len(used) == 58, "all transition fields")
    print("58 fields: 44 reports, 6 data, 8 panic")


def extent(x, y):
    # Count each instruction once. The expression walk deliberately skips
    # signum, mode dispatch and allocation. Assign them to separate checks.
    class Visited(dict):
        def __getitem__(self, key):
            self.visited.add(key)
            return super().__getitem__(key)

    ops = Visited(decode(x)), Visited(decode(y))
    for code, same, panic in zip(ops,(0x40d,0x3f8),(0xce0,0xcd0)):
        code.visited = set()
        block(code, 0x6f, 0xba, "test rcx, rcx", "setg al", "test rbx, rbx", "setg r10b",
              "cmp al, r10b", f"je {same:#x}", "mov r13, rcx", "neg r13", "cmovs r13, rcx",
              "mov rbp, rbx", "neg rbp", "cmovs rbp, rbx", "cmp rbp, r13", "mov r14, r13",
              "cmovb r14, rbp", "mov r11, r14", "test rcx, rcx", "jns 0xba", "test r14, r14",
              f"js {panic:#x}", "mov r11, r14", "neg r11")
        block(code, 0x36, 0x55, "test r15, r15", "sets al", "setg r10b", "sub r10b, al",
              "test rbx, rbx", "sets al", "setg r11b", "sub r11b, al", "cmp r10b, r11b",
              "je 0x5d")
        block(code, 0x5d, 0x66, "cmp dword ptr [rsi], 1", "jne 0x1ae")
    guard.guards(*ops)
    price.compare(*ops)
    with redirect_stdout(StringIO()):
        events.flat.zero(x,y)
    for side, visited in enumerate(ops):
        code = dict(visited)
        symbolic = set()
        for kwargs in ({}, {"residual":True}, {"fold":True}, {"fold":False},
                       {"arm":"plain"}, {"arm":"close"}):
            iterator, pcs = paths(code,side,**kwargs)
            for _ in iterator:
                pass
            symbolic.update(pcs)
        symbolic -= {0x36,0x5d,0xf9}
        def span(a,b):
            return {pc for pc in code if a <= pc < b}
        end = (0x68f,0x943)[side]
        fp = span(0xf9,0x181) | (span(0x220,0x24b) if side else span(0x224,0x24f))
        zero = span(0,0x17) | span(0x181,0x1ae) | span(end,end+18)
        panic = set()
        for pc in ((0x522,0xcd0) if side else (0x584,0xce0)):
            panic.update(span(pc,pc+37))
        groups = [symbolic, fp, zero, panic, visited.visited - symbolic]
        need(set().union(*groups) == set(code) and sum(map(len,groups)) == len(code), "partition")
        print("object" if not side else "target", "walk, allocation, zero, panic, remaining blocks",
              [(len(g),sum(code[p].size for p in g)) for g in groups])


def formatter(archive, row, t, dyn, *, share_credit=False):
    # Bind this transition's local definition, not the same-named one
    # in another codegen unit or the older transition from link.py.
    data = row[4]
    obj = ELFFile(BytesIO(data))
    funcs = elf.functions(data)
    vt_fields = (0x58b, 0xccd) if share_credit else (0x58e, 0xcea)
    vt, = {r["symbol"] for r in row[2] if r["offset"] in vt_fields}
    (_, method), = convert.pointers(obj, obj.get_section_by_name(vt))
    helper = funcs[method][1][2]["symbol"]
    units = {"transition": (data, obj, funcs)}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.startswith(("side.side.", "side.core-")):
            continue
        unit = subprocess.check_output(["ar", "p", archive, member])
        if member.startswith("side.core-"):
            label, definitions = "core", {}
        else:
            definitions = elf.functions(unit)
            if helper not in definitions:
                continue
            label = "unit"
        need(label not in units, "unique definition")
        units[label] = unit, ELFFile(BytesIO(unit)), definitions
    edges = {link.METHOD: [0x7d0528, *convert.EDGES[convert.QUANTITY][1:]]}
    node = events.uw.load_target()
    print("same archive, existing formatter and unit targets", method)
    names = {link.METHOD: method}
    if share_credit:
        body, fields = funcs[method]
        target = t.read(link.METHOD, t.fde_extent(link.METHOD))
        need((len(body), len(fields), len(target)) == (307, 8, 293), "formatter mismatch")
        need([r["symbol"] for r in fields if r["kind"] == 4] == [helper, helper], "unit calls")
        print("unmatched formatter", hex(link.METHOD), elf.sha(body), fields)
        print("object", body.hex())
        print("target", target.hex())
        names[convert.UNIT] = helper
    else:
        convert.check_methods(t, node, units, dyn, names, edges, {link.METHOD: "transition"})
    va = convert.UNIT
    need(names[va] == helper, "unit binding")
    unit, obj, definitions = units["unit"]
    code, refs = definitions[helper]
    raw = t.read(va, t.fde_extent(va))
    built = events.uw.Object(unit)
    (_, sec, off, size), = [x for x in built.functions() if helper in x[0]]
    f, g = built.frame(sec, off), node.frame(va)
    need(len(raw) == len(code) == size == f["range"] == 21, "unit extent")
    for key in ("range", "cie", "personality", "lsda", "types", "sites", "filters"):
        need(f[key] == g[key], key)
    need((f["cfa"], g["cfa"]) == (bytes(8), bytes(4)), "unit DW_CFA_nop counts")
    literal, pad = refs
    need(obj.get_section_by_name(literal["symbol"]).data() ==
         elf.rodata(t, 0x7d9d45, 2) == b"()" and "Formatter3pad" in pad["symbol"], "unit data")
    placed = bytearray(code)
    for r, p, kind, dst in zip(refs, (6, 17), (2, 9), convert.EDGES[va], strict=True):
        need((r["offset"], r["width"], r["kind"], r["addend"]) == (p, 4, kind, -4)
             and code[p:p+4] == bytes(4), "unit RELA")
        struct.pack_into("<i", placed, p, dst-va-p-4)
    need(placed == raw and all(placed != t.read(va+d, size) for d in (-1, 1)), "unit placement")
    print(hex(va), "object", code.hex(), "target", raw.hex(), "CFA", f["cfa"].hex(), g["cfa"].hex())


def build(root, args, t, x, y):
    src = events.source(root)
    subprocess.run(events.RUST+args+[src, "--out-dir", root], check=True)
    rows, _ = events.reader.bind_archive(root/"libside.a")
    row = rows[MOVE]
    need(row[1] == x, "full body")
    sec = t.secs[".rela.dyn"]
    dyn = {o:v for o,k,v in struct.iter_unpack("<QQq", elf.rodata(t,sec["addr"],sec["size"])) if k==8}
    with redirect_stdout(StringIO()):
        events.callers(t, rows, dyn)
    allocation(row, y, t)
    panics(row, y, t, dyn)
    formatter(root/"libside.a", row, t, dyn)
    for start in (0x522, 0xcd0):
        for offset in (3, 10, 17, 25, 33):
            bad = bytearray(y)
            bad[start+offset] ^= 1
            try:
                with redirect_stdout(StringIO()):
                    panics(row, bad, t, dyn)
            except ValueError:
                continue
            raise ValueError("panic mutation")
    print("eight panic field mutations and two slot edits rejected")
    return row


def main():
    x, y = bodies()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    print(hex(MOVE), "unmatched", len(x), len(y), elf.sha(x), elf.sha(y))
    t = elf.Target()
    args = events.deps()
    print(*events.RUST, "<locked dependencies> <tmp>/side.rs --out-dir <tmp>")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        one = build(Path(tmp)/"one", args, t, x, y)
        with redirect_stdout(StringIO()):
            two = build(Path(tmp)/"two", args, t, x, y)
        need(one[1] == two[1] and one[3] == two[3], "repeat body and frame")
        print("both builds checked against the same six target data loads and all report edges")
    for off in (0x107,0x10f,0x15c,0x16e,0x228,0x239,0x154,0x166,0x174,0x17d,0x129):
        bad = bytearray(y)
        bad[off] ^= 1
        try:
            with redirect_stdout(StringIO()):
                allocation(one, bad, t)
        except ValueError as exc:
            print("allocation mutation",hex(MOVE+off),str(exc))
            continue
        raise ValueError(hex(off))
    ops = decode(x), decode(y)
    print("cross by size overflow, reject, reports",sorted(cross(ops).items()))
    for off, bit in [(0x2b, 1), (0x53, 1), (0x61, 1), (0x1c2, 1),
                     (0x1d5, 0x28), (0x375+3, 8), (0x37d, 1)]:
        bad = bytearray(y)
        bad[off] ^= bit
        changed = decode(bad)
        need(ops[1].keys() == changed.keys(), "cross boundaries")
        try:
            cross((ops[0],changed))
        except ValueError as exc:
            print("cross mutation", hex(MOVE+off), str(exc))
            continue
        raise ValueError(hex(off))
    totals = check(ops, True)
    extent(x,y)
    for arm, count in (("cost",48), ("share",48), ("reject",2)):
        need(sum(n for k,n in totals.items() if k[0] == arm) == count, arm)
    for off, bit in [(0xc9, 2), (0xdb+1, 1), (0xf1,1), (0x24f,0x28), (0x262,0x28),
                     (0x26e,0x28), (0x279+1,1), (0x38b,1), (0x394,0x28), (0x3a4,0x28),
                     (0x3af,1), (0x3b4,1), (0x3ba,0x28), (0x3c6,1), (0xc5f,1)]:
        bad = bytearray(y)
        bad[off] ^= bit
        changed = decode(bad)
        need(ops[1].keys() == changed.keys(), "instruction boundaries")
        try:
            check((ops[0],changed))
        except ValueError as exc:
            print("rejected",hex(MOVE+off),str(exc))
            continue
        raise ValueError(hex(off))


if __name__ == "__main__":
    main()
