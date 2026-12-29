"""RE-012 #3921. Static comparison for three node #115 timed reads."""
import argparse
from functools import cache
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
q = runpy.run_path(str(HERE.parent / "RE-012-info-query-cleanup-115/census.py"))
require, sha, md, uleb = (q[k] for k in ("require", "sha", "MD", "uleb"))
ARMS = [
    ("categories", "read_categories", 0x29D0400, 0x2CF9FD0),
    ("perp_notes", "read_perp", 0x29C9160, 0x2CFA1E0),
    ("token_notes", "read_token", 0x29BF8B0, 0x2CFA3F0),
]
# (compiler symbol fragment, relocation type, linked address)
FIXED = [
    ("Timespec3now", 4, 0x5C842E0), ("sub_timespec", 4, 0x5C84210),
    ("16lock_shared_slow", 9, 0x64E0FD8), ("unlock_shared_slow", 9, 0x64E0FE8),
    ("sample_one_in", 9, 0x64E1028), ("CONFIG", 9, 0x64E0918),
    ("3LOG17h", 2, 0x64F01C0), ("Once4call", 9, 0x64DF9F0),
    ("panic_in_cleanup", 9, 0x64DF4C0), ("_Unwind_Resume", 4, 0x63F0A50),
]
SLOTS = {0x64E0FD8: 0x5BB1A60, 0x64E0FE8: 0x5BB2110, 0x64E1028: 0x1562120,
         0x64E7058: 0x4771F70, 0x64E0918: 0x64F06C0, 0x64DF9F0: 0x5C87D50,
         0x64DF4C0: 0x1680CAB, 0x64F01C0: 0x1568DE0, 0x64DF4A0: 0x635DE30,
         0x6411238: 0x1774C80, 0x6411240: 0x1774BF0, 0x6411248: 0x44E31F,
         0x63FE268: 0x1568980, 0x63FE270: 0x155FD80, 0x63FE278: 0x44E31F,
         0x64F06C0: 0x17785F0, 0x6411260: 0x44E31F, 0x63FE330: 0x44E31F,
         0x64DF830: 0x1680C10, 0x64DFFD0: 0x5C9D1A0}
POOL = {0x459010: struct.pack("<d", float("inf")), 0x459608: struct.pack("<d", 3.0),
        0x458D50: struct.pack("<d", 1e9), 0x450170: struct.pack("<dd", 2**52, 2**84),
        0x451210: struct.pack("<IIII", 0x43300000, 0x45300000, 0, 0)}


def objects(build):
    result = {}
    for path in (build / "release/deps").glob("timing-*.timing.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            require(not sym["st_value"] and sym["st_size"] == sec["sh_size"], "symbol extent")
            require(sec.name not in result, "use a fresh build directory")
            result[sec.name] = elf, sec
    return result


def relocations(elf, section):
    table = elf.get_section_by_name(".rela" + section)
    syms = elf.get_section(table["sh_link"])
    for r in table.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or elf.get_section(s["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], name, r["r_addend"], s


def frame(elf, sec):
    rel = [r[:4] for r in relocations(elf, ".eh_frame")]
    pc, = [off for off, kind, name, a in rel if (kind, name, a) == (2, sec.name, 0)]
    lsda = sec.name.replace(".text.", ".gcc_except_table.")
    aug = 4 if (pc+9, 2, lsda, 0) in rel else 0
    raw = elf.get_section_by_name(".eh_frame").data()
    end = pc - 4 + struct.unpack_from("<I", raw, pc-8)[0]
    require(struct.unpack_from("<IB", raw, pc+4) == (sec["sh_size"], aug), "FDE extent")
    if not aug:
        return dict(cfi=raw[pc+9:end].hex(), sites=[], site_bytes="")
    table = elf.get_section_by_name(lsda).data()
    require(table[:2] in (b"\xff\x9b", b"\xff\xff"), "LSDA encoding")
    pos = 2 if table[1] == 255 else uleb(table, 2, len(table))[1]
    require(table[pos] == 1, "site encoding")
    length, pos = uleb(table, pos+1, len(table))
    sites, limit = [], pos + length
    while pos < limit:
        row = []
        for _ in range(4):
            v, pos = uleb(table, pos, limit)
            row.append(v)
        sites.append(row)
    require(pos == limit, "LSDA size")
    return dict(cfi=raw[pc+13:end].hex(), sites=sites, site_bytes=table[:limit].hex())


def helper_frame(node, elf, sec, va):
    f = frame(elf, sec)
    cfi = node.cfi(va)
    src = bytes.fromhex(f["cfi"])
    require(src == cfi or src + bytes(4) == cfi or cfi + bytes(4) == src, "CFI")
    require(node.sites(va) == (f["sites"], f["site_bytes"]), "helper LSDA")
    return dict(target_cfi=cfi.hex(), **f)


def drop_check(node, obj, name, va, plain):
    elf, sec = obj[name]
    raw = sec.data()
    edges = q["peer"](node, plain)
    fields = [dict(offset=o, kind=k, symbol=n, addend=a)
              for o, k, n, a, _ in relocations(elf, name)]
    require("btree" in fields[0]["symbol"] and "vec_deque" in fields[1]["symbol"]
            and fields[-1]["symbol"] == "_Unwind_Resume", "drop symbols")
    placed = q["place"]((raw, fields), va, edges)
    target = node.code(va)
    require(placed == target, "drop " + hex(va))
    for i in range(len(edges)):
        wrong = edges.copy()
        wrong[i] += 1
        require(q["place"]((raw, fields), va, wrong) != target, "drop control")
    return dict(va=hex(va), unwind=helper_frame(node, elf, sec, va), symbol=name, fields=fields, edges=list(map(hex, edges)),
                raw=raw.hex(), target_sha256=sha(target), fde=node.frame(va),
                raw_equal=sum(a == b for a, b in zip(raw, target)), placed_equal=len(target))


def references(ins):
    out = {}
    for i in ins:
        if "rip" in i.op_str:
            off = i.disp_offset
            addr = i.address + i.size + i.disp
            kind = 9 if i.mnemonic == "call" else 2
        elif i.mnemonic == "call":
            off, addr, kind = i.imm_offset, i.operands[0].imm, 4
        else:
            continue
        require(i.size == off + 4, "reference width")
        out[i.address] = (i.address + off, kind, addr)
    return out


def overlap(ins):
    # Verify the two multiply/add-with-carry sequences and the unsigned
    # selection. Only the listed register and frame-slot choices vary.
    first, second = [j for j, i in enumerate(ins) if i.mnemonic == "mul"]
    lo = ins[first+1].op_str.split(",")[0]
    stamp = ins[second+9].op_str.split(",")[0]
    slot = ins[first].disp
    require((lo, stamp, slot) in (("r15", "r12", 0x48), ("r12", "r13", 0x58)), "locations")

    def check(j, seq):
        for i, expected in zip(ins[j:j+len(seq)], seq, strict=True):
            require(i.mnemonic + " " + i.op_str == expected, expected)

    check(first-1, [
        "mov eax, 0x3b9aca00", f"mul qword ptr [rsp + {slot:#x}]", f"mov {lo}, rax",
        f"movzx eax, byte ptr [rsp + {slot-8:#x}]", "mov byte ptr [rsp + 6], al",
        f"mov eax, dword ptr [rsp + {slot+8:#x}]", f"add {lo}, rax", "adc rdx, 0",
        "xor ebx, ebx", "neg rdx", "sbb rbx, rbx", "mov rsi, qword ptr [r14 + 0xb00]",
    ])
    read, = [j for j, i in enumerate(ins) if i.op_str == f"{stamp}, qword ptr [r14 + 0x118]"]
    require(first < read < second and ins[read+1].op_str == f"{stamp}, {stamp}"
            and ins[read+1].mnemonic == "test" and ins[read+2].mnemonic == "je", "writer")
    skip = ins[read+2].operands[0].imm
    require(any(i.address == skip and i.mnemonic == "xor" and i.op_str == "eax, eax"
                for i in ins), "no stamp")
    check(second-2, [
        f"or rbx, {lo}", "mov eax, 0x3b9aca00", "mul qword ptr [rsp + 0x18]",
        "mov ecx, dword ptr [rsp + 0x20]", "add rax, rcx", "adc rdx, 0", "xor esi, esi",
        "neg rdx", "mov ecx, 0", "sbb rcx, rcx", "or rcx, rax", f"cmp {stamp}, rbx",
        f"cmova rbx, {stamp}", "cmp byte ptr [rsp + 6], 0", f"cmovne rbx, {stamp}",
        "sub rcx, rbx", "cmovb rcx, rsi", "cmp byte ptr [rsp + 0x10], 0", "xorpd xmm0, xmm0",
    ])
    require(ins[second+17].mnemonic == "jne" and ins[second+18].op_str == "xmm1, rcx",
            "missing end")
    j, = [j for j, i in enumerate(ins) if i.mnemonic == "bt"]
    check(j-1, ["movabs rcx, 0x10078c000", "bt rcx, rax"])
    require(ins[j-3].op_str == "rax, 0x20" and ins[j-2].mnemonic == "ja"
            and ins[j+1].mnemonic == "jae", "configuration range")
    return [ins[i].address - ins[0].address for i in (first, read, second, j)]


def boundaries():
    # Algebraic checks of the observed mask and borrow idioms, no emulation.
    top = (1 << 64) - 1
    samples = [None, 0, 1, 9, 10, top-1, top, top+1, top*10**9 + 999999999]
    count = 0
    for t0 in samples:
        for t1 in samples:
            for w in (0, 1, 9, 10, top):
                def packed(t):
                    return ((t or 0) & top) | (top if (t or 0) >> 64 else 0)
                base = w if t0 is None or w > packed(t0) else packed(t0)
                diff = packed(t1) - base
                result = None if not w else (0 if t1 is None or diff < 0 else diff)
                expected = None if not w else max(0, min(top, t1 or 0) - max(w, min(top, t0 or 0)))
                require(result == expected, "overlap boundary")
                count += 1
    require([x for x in range(256) if x <= 32 and (0x10078C000 >> x) & 1]
            == [14, 15, 19, 20, 21, 22, 32], "configuration mask")
    return count


def location(node, elf, name, dest):
    raw = elf.get_section_by_name(name).data()
    require(raw == node.read(dest, 24, ".data.rel.ro") and raw[:8] == bytes(8), "location bytes")
    (o, k, _, a, sym), = relocations(elf, name)
    section = elf.get_section(sym["st_shndx"])
    pos = sym["st_value"] + a
    require((o, k) == (0, 1) and section.data()[pos:pos+76] == node.read(SLOTS[dest], 76, ".rodata"),
            "location path")


def lazy_method(node, obj, symbol, va, loc):
    elf, sec = obj[symbol]
    raw = sec.data()
    target = node.code(va)
    placed = bytearray(raw)
    refs = []
    expected = [(".data.rel.ro.", 2, loc), ("unwrap_failed", 9, 0x64DF830),
                ("panic_poisoned", 9, 0x64DFFD0)]
    for (o, k, name, a, _), (fragment, kind, dest) in zip(relocations(elf, symbol), expected, strict=True):
        require(fragment in name and k == kind and a == -4 and raw[o:o+4] == bytes(4), name)
        if k == 2:
            location(node, elf, name, dest)
        struct.pack_into("<i", placed, o, dest + a - (va + o))
        refs.append([o, k, name, a, hex(dest)])
    require(placed == target and not node.frame(va)["lsda"], "Once method " + hex(va))
    for o, *_ in refs:
        bad = placed.copy()
        bad[o] ^= 1
        require(bad != target, "method corruption")
    return dict(frame=node.frame(va), unwind=helper_frame(node, elf, sec, va), symbol=symbol, fields=refs, target_sha256=sha(target),
                raw=raw.hex(), raw_equal=sum(a == b for a, b in zip(target, raw)), placed_equal=len(raw))


def lazy_dispatch(node, obj, entry):
    elf, sec = obj[".text." + entry]
    names = [name for _, _, name, _, _ in relocations(elf, sec.name) if name.startswith(".data.rel.ro.")]
    methods = []
    for index, (vt, loc) in enumerate(((0x6411220, 0x6411260), (0x63FE250, 0x63FE330))):
        table, site = names[2*index:2*index+2]
        location(node, elf, site, vt+40)
        require(elf.get_section_by_name(table).data() == node.read(vt, 40, ".data.rel.ro"), "table")
        for (o, k, name, a, _), (offset, label) in zip(relocations(elf, table),
                [(24, "vtable.shim"), (32, "call_once_force")], strict=True):
            require((o, k, a) == (offset, 1, 0) and label in name, "method slot")
            methods.append(lazy_method(node, obj, name, SLOTS[vt+o], loc))
    return methods


def once_records(node):
    path = node.read(0x44E31F, 76, ".rodata")
    require(path == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs",
            "std revision")
    records = {}
    for vt in (0x6411220, 0x63FE250):
        b = node.read(vt, 64, ".data.rel.ro")
        require(b[:24] == struct.pack("<QQQ", 0, 8, 8) and b[48:] == struct.pack("<QII", 76, 219, 20),
                "vtable and location")
        records[hex(vt)] = b.hex()
    for cell, offset in ((0x64F01C0, 24), (0x64F06C0, 80)):
        require(node.read(cell+offset, 4, ".data") == struct.pack("<I", 3), "initial Once state")
    return records


def inspect(node, obj, number):
    name, reader, wrapper, input_va = ARMS[number]
    request, va, timed, plain, pair, _ = q["ARMS"][number]
    callers = [i for i in node.instructions(wrapper) if i.mnemonic == "call"
               and i.op_str == hex(va)]
    require([i.address-wrapper for i in callers] == [0x79, 0x882], "caller offsets")
    target = node.code(va)
    require(len(target) == 1639, "target extent")
    ti = node.instructions(va)
    tr = references(ti)
    elf, sec = obj[".text." + name]
    source = sec.data()
    si = list(md.disasm(source, 0))
    require(si[-1].address + si[-1].size == len(source), "source decode")
    sr = references(si)
    by_field = {o: addr for addr, (o, _, _) in sr.items()}
    # The two Location records are separate in the linked image. Log both
    # uses even when LLVM shares one anonymous object.
    lazy = iter([0x6411220, 0x6411248, 0x63FE250, 0x63FE278])
    drops, fields, targets = {}, [], {}
    for off, kind, symbol, a, sym in relocations(elf, sec.name):
        base = by_field[off]
        require(source[off:off+4] == bytes(4), "nonzero relocation")
        if symbol.startswith(".LCPI"):
            pool = elf.get_section(sym["st_shndx"]).data()[sym["st_value"]:]
            dest, = [addr for addr, data in POOL.items() if pool.startswith(data)]
            expected = 2
        elif symbol.startswith(".data.rel.ro."):
            dest, expected = next(lazy), 2
        elif symbol == "sample":
            dest, expected = 0x64E7058, 9
        elif reader + "17h" in symbol:
            dest, expected = input_va, 4
        elif "drop_in_place" in symbol:
            dest = timed if "$LP$f64" in symbol else pair if "option..Option" in symbol else plain
            expected = 4
            if dest not in drops:
                drops[dest] = drop_check(node, obj, symbol, dest, plain)
            require(drops[dest]["symbol"] == symbol, "drop alias")
        else:
            (expected, dest), = [(k, v) for part, k, v in FIXED if part in symbol]
        require(kind == expected and (a == -4 or a == 20 and dest == 0x64F01C0), symbol)
        targets[base] = dest + a + 4
        fields.append([off, kind, symbol, a, hex(targets[base])])
    require(set(drops) == {plain, timed, pair} and set(targets) == set(sr), "edge coverage")
    require(next(lazy, None) is None, "lazy data")
    actual = {pc: v for pc, (_, _, v) in tr.items()}
    require(list(actual.values()).count(input_va) == 2, "two read paths")
    ts, lsda = node.sites(va)
    sf = frame(elf, sec)
    tg = flow(ti, actual, ts)
    sg = flow(si, targets, sf["sites"])
    require(tg["root"] == sg["root"], "branch/call/cleanup discrepancy")
    require(len(ts) == len(sf["sites"]) == 16, "site count")
    require(len(tr) == 49 and len(sr) == 50, "reference count")
    require(len(source) == 1569 and len(si) == 317 and len(ti) == 325, "comparison changed")
    # Change a conditional branch, a reader destination and a landing pad independently.
    wrong = actual.copy()
    wrong[next(k for k in actual if actual[k] == input_va)] += 1
    require(flow(ti, wrong, ts)["root"] != sg["root"], "wrong reader")
    altered = [list(s) for s in ts]
    altered[3][2] = 0
    try:
        flow(ti, actual, altered)
    except ValueError as err:
        require(str(err) == "unvisited code", "unexpected rejection")
    else:
        raise ValueError("lost drop accepted")
    for i in ti:
        if i.mnemonic == "jbe":
            at = i.address - va
            bad = bytearray(target)
            require(bad[at] == 0x76, "threshold encoding")
            bad[at] = 0x72  # jb, admit equality
            require(flow(list(md.disasm(bytes(bad), va)), actual, ts)["root"] != sg["root"],
                    "changed threshold")
            break
    else:
        raise ValueError("no budget test")
    return dict(request=request, wrapper=node.frame(wrapper),
                calls=[[hex(i.address), i.bytes.hex()] for i in callers],
                reader=node.frame(input_va), cleanup=list(drops.values()),
                target=dict(frame=node.frame(va), sha256=sha(target), code=target.hex(),
                            refs=[[pc-va, o-va, k, hex(d)] for pc, (o, k, d) in tr.items()],
                            sites=ts, site_bytes=lsda, cfi=node.cfi(va).hex(), graph=tg, arithmetic=overlap(ti)),
                compiler=dict(symbol=name, sha256=sha(source), code=source.hex(),
                              relocations=fields, graph=sg, arithmetic=overlap(si), **sf))


def flow(insns, refs, sites):
    """Hash the ordered event tree including exceptional edges at calls."""
    start = insns[0].address
    code = {i.address: i for i in insns}
    seen, calls = set(), {}
    end = start + sum(i.size for i in insns)
    for off, size, pad, _ in sites:
        require(start+off in code and (start+off+size in code or start+off+size == end)
                and start+pad in code, "LSDA instruction boundary")

    @cache
    def visit(pc):
        i = code[pc]
        seen.add(pc)
        op, after = i.mnemonic, pc+i.size
        if op == "jmp":
            return visit(i.operands[0].imm)
        if op.startswith("j"):
            event = [op, visit(after), visit(i.operands[0].imm)]
        elif op == "ret":
            event = [op]
        elif op == "call":
            dest = refs[pc]
            pads = [(p, a) for o, n, p, a in sites if o <= pc-start < o+n]
            require(len(pads) <= 1, "overlapping sites")
            pad, action = pads[0] if pads else (0, 0)
            calls[pc-start] = [hex(dest), pad, action]
            event = [op, dest, action, visit(start+pad) if pad else None,
                     None if dest in (0x64DF4C0, 0x63F0A50) else visit(after)]
        elif pc in refs:
            event = [op, refs[pc], visit(after)]
        elif op.startswith("lock ") or op in ("mul", "adc", "neg", "sbb", "cmova", "cmovne",
                                              "cmovb", "bt", "cvtsi2sd", "addsd", "unpckhpd"):
            event = [op, visit(after)]
        elif "[r14 +" in i.op_str or "[rsi + 0xb20]" in i.op_str:
            event = [op, i.op_str.split("[", 1)[1], visit(after)]
        elif "0x10078c000" in i.op_str or "0x3b9aca00" in i.op_str or i.op_str == "edi, 0x32":
            event = [op, i.op_str, visit(after)]
        else:
            return visit(after)
        return sha(json.dumps(event).encode())

    root = visit(start)
    require(seen == set(code), "unvisited code")
    return dict(root=root, instructions=len(seen), calls=[[k, *v] for k, v in sorted(calls.items())])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = q["Image"](q["NODE"])
    elf = ELFFile(io.BytesIO(node.data))
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", rel.data()) if a in SLOTS}
    require(slots == {a: (8, v) for a, v in SLOTS.items()}, "dynamic anchors")
    for va, raw in POOL.items():
        require(node.read(va, len(raw), ".rodata") == raw, "constant")
    obj = objects(args.build)
    rows = [inspect(node, obj, index) for index in range(3)]
    methods = [lazy_dispatch(node, obj, row["compiler"]["symbol"]) for row in rows]
    require(methods[0] == methods[1] == methods[2], "shared methods")
    data = dict(methods=methods[0], once=once_records(node), overlap_cases=boundaries(),
                target_sha256=q["SHA"], slots={hex(a): hex(v) for a, v in SLOTS.items()},
                constants={hex(a): v.hex() for a, v in POOL.items()}, arms=rows,
                inputs={f: sha((HERE/f).read_bytes()) for f in ("Cargo.lock", "Cargo.toml", "src/lib.rs")})
    record = json.dumps(data, indent=1) + "\n"
    path = HERE / "comparison.json"
    if args.write:
        path.write_text(record, encoding="utf-8")
    else:
        require(record == path.read_text(encoding="utf-8"), "record drift")
    print("RE-012 #3921 node #115", q["SHA"])
    for row in rows:
        drops = row["cleanup"]
        print(row["request"], "1569 vs 1639, event tree", row["target"]["graph"]["root"],
              "cleanup raw", sum(d["raw_equal"] for d in drops),
              "placed", sum(d["placed_equal"] for d in drops))
    print("Shared Once methods raw", sum(m["raw_equal"] for m in methods[0]),
          "placed", sum(m["placed_equal"] for m in methods[0]))
    print(data["overlap_cases"], "overlap cases and all 256 configuration bytes")
    print("Wrong reader, missing pad, strict threshold and drop destination controls passed")


if __name__ == "__main__":
    main()
