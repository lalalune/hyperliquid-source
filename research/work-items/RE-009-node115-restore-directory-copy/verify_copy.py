"""RE-009. Bind the copy runner to the actual quote and error implementations."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"RE-009-node115-current-evm-snapshot"))
from verify_save import (Object, SHA256, at, compare, decode, import_name, load_image,
                         relative, require, sha, signed)

COPY, RENDER, WAIT = 0x15028f0, 0x15b0450, 0x1535fd0
COLLECT, JOIN, QUOTE = 0x1541040, 0x150d100, 0x5c67050
ERROR, NEW, REF, BOX = 0x14cca10, 0x14cbe80, 0x14cb630, 0x14cb970
DEBUG, DISPLAY, DROP = 0x14ca700, 0x5c66f50, 0x14c5370
FREE, MALLOC, GROW, FAIL = 0x64df4a0, 0x64df480, 0x64df688, 0x64df498
MEMCPY, RESERVE, TRIM, UNWIND = 0x64df508, 0x5c66fe0, 0x150caf0, 0x63f0a50
EXPECTED = {
    COLLECT: [TRIM, 0x64e0a60, MALLOC, TRIM, 0x64e0a60, 0x14cac50, FAIL, FREE, FREE,
              UNWIND, 0x1539860, UNWIND],
    QUOTE: [GROW, MEMCPY, GROW, MEMCPY, GROW, GROW, GROW, GROW, *([RESERVE]*4),
            0x94725e, FREE, 0x947200, 0x64c29b0, 0x64df6b8, 0x947260, 0x64c29c8,
            0x64df730, 0x947236, 0x64c2998, 0x64df730, FREE, UNWIND],
    JOIN: [FAIL, MALLOC, MEMCPY, 0x14cac50, MEMCPY, GROW, 0x14cac50, 0x63fc2d8,
           0x64df520, FAIL, FREE, UNWIND],
    ERROR: [0x64e00b8, NEW],
    NEW: [0x63fa258, MALLOC, 0x64df490, 0x1553950, UNWIND, 0x64df4c0],
    REF: [0x63f99c0], BOX: [0x63f9f60], DEBUG: [0x464a88], DISPLAY: [0x947209],
    DROP: [0x1553950],
}
SLOTS = {
    FREE: (0x635de30, "_rjem_sdallocx"), MALLOC: (0x6355830, "_rjem_malloc"),
    GROW: (0x141e080, "grow_one"), FAIL: (0x141e264, "handle_error"),
    0x64e0a60: (QUOTE, "5shlex5bytes6Quoter5quote"), 0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64df730: (0x1680e60, "5panic"), 0x64df520: (0x1681da0, "panic_const_add_overflow"),
    0x64e00b8: (0x5c8afb0, "Backtrace7capture"), 0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
}
DIRECT = {TRIM: "trim_matches", 0x14cac50: "do_reserve_and_handle", UNWIND: "_Unwind_Resume",
          0x1539860: "drop_in_place$LT$alloc..vec..Vec$LT$alloc..borrow..Cow",
          RESERVE: "do_reserve_and_handle", NEW: "9construct", 0x1553950: "lazy_lock..LazyLock"}
TABLES = {
    0x63fa258: {0: 0x14cb740, 8: REF, 16: BOX, 24: 0x14cba80, 32: 0x14cbd30, 40: 0x14cb8c0},
    0x63f99c0: {24: DEBUG, 32: DISPLAY, 40: 0x63f99a0, 48: 0x14c5870, 56: 0x14c5a80,
                64: 0x14c5730, 72: 0x15ae3d0, 80: 0x14c5890},
    0x63f9f60: {0: DROP, 24: 0x14cd240, 32: 0x14cd390, 40: 0x63f9f40, 48: 0x14cd380,
                56: 0x14c5ad0, 64: 0x14c5760, 72: 0x14c5780, 80: 0x14c58d0},
}
LOCATIONS = {0x64c29b0: (224, 46), 0x64c29c8: (225, 13), 0x64c2998: (410, 9),
             0x63fc2d8: (204, 1)}


def trace(im, md, rel):
    observations = {}
    ops = {}
    for addr in (0x44681e0, COPY, RENDER, WAIT, 0x1502f90, 0x1531e30,
                 0x14cba80, 0x14c5a80, TRIM, 0x14cac50, RESERVE, 0x1539860, 0x15ad510):
        code, ins = decode(im, md, addr)
        ops.update({i.address: i for i in ins})
        observations[addr] = dict(end=addr+len(code), sha256=sha(code), instructions=len(ins))
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume"
            and import_name(im, MEMCPY) == "memcpy" and import_name(im, 0x64df9f8) == "bcmp",
            "imports")
    for call in (0x4468379, 0x44684dc, 0x4468700):
        require(ops[call-6].op_str == "r8d, 1" and rel[call+6+ops[call].disp] == COPY, "link")
    for site, endpoint in {
            0x1502920: 0x1500a60, 0x1502962: 0x5cab560, 0x150297d: 0x5c8e8c0,
            0x1502990: 0x16815e0, 0x15029b7: 0x1500a60, 0x15029d9: 0x5c8f4c0,
            0x1502a51: RENDER, 0x1502a95: WAIT, 0x1502ad5: ERROR, 0x1502ae4: 0x1500b90,
            0x15b04a0: COLLECT, 0x15b0546: JOIN, 0x15b0618: 0x15ad510,
            0x1535ff8: 0x1501360, 0x153604c: 0x1502f90, 0x1536072: 0x15020f0,
            0x15360e5: 0x1531e30, 0x1536230: 0x5c94cb0, 0x15362fa: 0x5c94a80,
            0x1531f19: 0x167ff90, 0x1531f2a: 0x15322e0, 0x15320a0: 0x15399f0}.items():
        i = ops[site]
        require(i.mnemonic == "call" and
                (i.operands[0].imm if i.imm_size else rel[site+i.size+i.disp]) == endpoint, hex(site))
    for site, data in {
            0x15029ed: b"-al", 0x15029f4: b"-R", 0x1502a05: b"cp",
            0x1502b04: b"\x16copy_dir_with_options \xc0\0", 0x15b052f: b" ",
            0x153600f: b"\rshell_rs_out/\xc0\0", 0x1502fb4: b"tmp",
            0x1503022: b"\xc0\x01/\xc0\x01/\xc0\0", 0x150312d: b"\x05/tmp/\xc0\0",
            0x15360d3: b"2>&1", 0x1536147: b"\x01(\xc0\x04) > \xc0\x0c 2>&1 && rm \xc8\x01\0",
            0x1536190: b"\x01(\xc0\x12) > /dev/null 2>&1\0", 0x15361f1: b"-c",
            0x153621c: b"/bin/sh", 0x1536473: b"\rinvalid cmd: \xc0\0",
            0x1536511: b"\x1fShell::wait_inner failed, cmd: \xc0\0"}.items():
        i = ops[site]
        require(i.mnemonic == "lea" and at(im, site+i.size+i.disp, len(data)) == data, hex(site))
    for site, expected in {
            0x1502928: "je 0x1502aeb", 0x15029fd: "cmovne rdx, rcx",
            0x1502a3d: "mov byte ptr [rsp + 0x48], 0", 0x1502a61: "jo 0x1502ad5",
            0x1502a75: "mov byte ptr [rsp + 0xb8], 2", 0x15b04aa: "jne 0x15b04f5",
            0x1503108: "je 0x150323b", 0x150311e: "lea rax, [rsp + 0x50]",
            0x1503207: "je 0x1503261", 0x150323b: "mov rax, qword ptr [rsp + 0x60]",
            0x1535fe9: "movzx ebp, byte ptr [rdi + 0x18]", 0x15360f6: "jmp 0x15361c9",
            0x1536100: "cmp byte ptr [r14], 0x28", 0x153610a: "cmp byte ptr [r14 + r12 - 1], 0x29",
            0x153611e: "je 0x153617f", 0x1536208: "cmp bpl, 2", 0x1536266: "call r13",
            0x1536304: "je 0x15363b6", 0x1536403: "test ebx, ebx", 0x1536405: "jne 0x15364f5"
    }.items():
        i = ops[site]
        require(i.mnemonic+" "+i.op_str == expected, hex(site))
    require(rel[0x1536247+ops[0x1536240].disp] == 0x5c94bb0 and
            rel[0x1502fd6+ops[0x1502fcf].disp] == 0x64f06c0, "argument loop and config")
    return observations


def sources(release):
    deps = release/"deps"
    binary = release/"restore-words"
    stem, = [p.name for p in deps.glob("restore_words-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    funcs = {}
    for path in sorted(deps.glob(stem+".*.rcgu.o")):
        if ".restore_words." not in path.name and ".shlex-" not in path.name:
            continue
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (symbol, body, _) in obj.functions.items():
            if live.get(symbol) == len(body):
                require(symbol not in funcs, "ambiguous symbol")
                funcs[symbol] = obj, sec
    return funcs


def refs(pair):
    return [s.removeprefix(".text.").removeprefix("unlikely.")
            for _, _, _, (s, _, _) in pair[0].edges(pair[1])]


def select(funcs):
    def unique(token, names):
        name, = [n for n in names if token in n]
        return name

    def table(name):
        obj, sec = funcs[name]
        _, _, _, (_, key, _) = next(obj.edges(sec))
        return refs((obj, key))

    copy = unique("13restore_words4copy17", funcs)
    render = unique("Quoter4join", refs(funcs[copy]))
    error = unique("anyhow..Error$GT$4from17", refs(funcs[copy]))
    joined = refs(funcs[render])
    new = unique("9construct", refs(funcs[error]))
    v = table(new)
    require(len(v) == 6 and all(t in name for t, name in zip(
        ("object_drop", "object_ref", "object_boxed", "object_downcast", "object_drop_front",
         "no_backtrace"), v)), "anyhow vtable")
    borrowed, boxed = table(v[1]), table(v[2])
    collect = unique("spec_from_iter", joined)
    quote, second = [s for s in refs(funcs[collect]) if "5shlex5bytes6Quoter5quote" in s]
    require(quote == second and "QuoteError" in boxed[0] and
            "QuoteError$u20$as$u20$core..fmt..Debug" in borrowed[0] and
            "QuoteError$u20$as$u20$core..fmt..Display" in borrowed[1], "quote type")
    return {COPY: copy, RENDER: render, COLLECT: collect, JOIN: unique("slice..Join", joined),
            QUOTE: quote, ERROR: error, NEW: new, REF: v[1], BOX: v[2], DEBUG: borrowed[0],
            DISPLAY: borrowed[1], DROP: boxed[0], 0x14cba80: v[3]}


def data_ref(im, rel, obj, key, dest, selected):
    data = obj.data[key]
    edges = list(obj.edges(key))
    if dest in TABLES:
        expected = TABLES[dest]
        require(data == at(im, dest, len(data)) and len(data) == max(expected)+8,
                "vtable raw layout")
        methods = {}
        for off, kind, add, (sym, _, pos) in edges:
            require(kind == 1 and not add and not pos and rel[dest+off] == expected[off], "method")
            va = expected[off]
            if va in selected:
                require(sym.removeprefix(".text.") == selected[va], "live method")
            methods[off] = sym
        require(methods.keys() == expected.keys(), "method count")
        return dict(table=expected, symbols=methods, data=data.hex())
    if dest in LOCATIONS:
        line, col = LOCATIONS[dest]
        (off, kind, add, (_, path_key, pos)), = edges
        require((off, kind, add, pos) == (0, 1, 0, 0) and len(data) == 24, "source pointer")
        length = int.from_bytes(at(im, dest+8, 8), "little")
        path = at(im, rel[dest], length)
        local = obj.data[path_key][:int.from_bytes(data[8:16], "little")]
        coords = line.to_bytes(4, "little")+col.to_bytes(4, "little")
        require(data[16:] == coords == at(im, dest+16, 8), "line and column")
        if dest == 0x63fc2d8:
            require(local == path and path.endswith(b"core/src/iter/traits/accum.rs"), "sum")
        else:
            require(local.endswith(b"/shlex-1.3.0/src/bytes.rs") and
                    path.endswith(b"/z_vendor/shlex-1.3.0/src/bytes.rs"), "shlex source")
        return dict(path=path.decode(), line=line, column=col, path_equal=local == path)
    require(not edges and data == at(im, dest, len(data)), "literal")
    return dict(literal=data.decode())


def verify(release):
    im = load_image()
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    obs = trace(im, md, rel)
    funcs = sources(release)
    selected = select(funcs)
    records, rebuilt, excluded = [], bytearray(), []
    for start, symbol in selected.items():
        obj, sec = funcs[symbol]
        name, code, fields = obj.functions[sec]
        target, ins = decode(im, md, start)
        require(code == obj.data[sec] and name == symbol, "FUNC extent")
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        if start not in EXPECTED:
            gap = dict(start=start, size=len(target), symbol=symbol, code=code.hex(),
                       target_hex=target.hex(), relocations=masks, symbols=refs((obj, sec)))
            if start == 0x14cba80:
                (o, k, a, (_, key, pos)), = obj.edges(sec)
                require((o, k, a) == (8, 2, -4) and start+12+signed(target, 8) == 0x452650 and
                        relative(im, 0x14c5a83, b"\x0f\x10\x05") == 0x452650, "type id")
                gap.update(target_id=at(im, 0x452650, 16).hex(),
                           source_id=obj.data[key][pos:pos+16].hex())
                require(gap["target_id"] != gap["source_id"], "recheck type identity")
            else:
                require(len(target) != len(code), "recheck adapter")
            excluded.append(gap)
            continue
        require(len(code) == len(target), hex(start))
        result = compare(code, target, masks)
        require(result["relocation_qualified"], "instructions")
        operands = []
        for field, (o, k, a, (sym, key, pos)), dest in zip(
                fields, obj.edges(sec), EXPECTED[start], strict=True):
            require(field == (o, k, -4) and a == -4 and not pos and code[o:o+4] == bytes(4),
                    "RELA field")
            op, = [i for i in ins if i.address+i.size == start+o+4]
            require(start+o+4+signed(target, o) == dest, "operand target")
            edge = dict(site=op.address, destination=dest, symbol=sym)
            if k == 4:
                require(op.mnemonic in ("call", "jmp") and op.imm_size == 4 and
                        DIRECT[dest] in sym, "direct")
            else:
                require("rip" in op.op_str and op.disp_size == 4, "RIP operand")
                if k == 2:
                    require(op.mnemonic == "lea", "data")
                    edge.update(data_ref(im, rel, obj, key, dest, selected))
                elif k == 9 and dest == MEMCPY:
                    require(sym == "memcpy", "import")
                else:
                    va, token = SLOTS[dest]
                    require(k == 9 and rel[dest] == va and token in sym, "GOT")
                    edge["resolved"] = va
            operands.append(edge)
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            masked = [(o, dest) for (o, _, _), dest in zip(fields, EXPECTED[start]) if o <= i < o+4]
            require(compare(code, bad, masks)["relocation_qualified"] == bool(masked), "mask")
            if masked:
                (o, dest), = masked
                require(start+o+4+signed(bad, o) != dest, "redirect")
        records.append(dict(start=start, end=start+len(target), instructions=len(ins),
                            symbol=symbol, target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_body_sha256=sha(code),
                            comparison=result, relocations=masks, references=operands))
        rebuilt.extend(code)
    return dict(target_sha256=SHA256, capstone=cs.__version__, observations=obs,
                records=records, excluded=excluded), rebuilt.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("release", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.release)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        print(hex(row["start"]), row["end"]-row["start"], row["comparison"]["raw_equal_bytes"],
              "raw equal, all byte changes rejected")
    for row in report["excluded"]:
        print(hex(row["start"]), len(row["code"])//2, "against", row["size"], "excluded")
    for path, body in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
