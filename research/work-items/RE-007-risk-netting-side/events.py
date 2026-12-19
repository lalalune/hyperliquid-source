"""RE-007. Resolve the shared overflow recorder out of the same ThinLTO archive."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import os
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

import flat
import reader
from convert import pointers
from joined import A, MOVE, P, RUST, decode, dependencies, elf, need, uw

SLOT, EVENT, STATE, VTABLE = 0x64e4ea8, 0x4524e40, 0x64fdb00, 0x648f290
INIT, SHIM, FORCE = 0x452bb30, 0x452bad0, 0x45299d0
BAL, SIZE, CHANGE, NTL, GAP = 0x648b9c0, 0x648b9d8, 0x648ba08, 0x648ba50, 0x64935f8
LOC = {
    BAL: ("mod.rs", 834, 60), SIZE: ("mod.rs", 832, 64),
    CHANGE: ("impl_sz.rs", 39, 68), NTL: ("impl_ntl.rs", 70, 72),
    GAP: ("impl_ntl.rs", 70, 72),
}
# Overflow edges in the two builds, paired by arithmetic role. Two JNO
# fallthroughs. Plain size reuses the overflow bit captured in BPL.
EDGES = {
    A: [(0xa5, 0xa5, GAP), (0x19f, 0x182, NTL)],
    MOVE: [
        (0x30, 0x2d, CHANGE), (0xe7, 0xe7, NTL), (0x1b1, 0x1b1, SIZE),
        (0x1d4, 0x1d7, NTL), (0x258, 0x251, NTL), (0x268, 0x264, BAL),
        (0x274, 0x270, NTL), (0x27d, 0x279, NTL), (0x3a2, 0x396, NTL),
        (0x3b2, 0x3a6, CHANGE), (0x3c8, 0x3bc, BAL), (0x3df, 0x3d3, CHANGE),
        (0x3eb, 0x3e2, SIZE), (0x491, 0x47b, BAL), (0x4a1, 0x48e, NTL),
        (0x4c0, 0x4ad, NTL), (0x4cc, 0x4b9, SIZE), (0x4dc, 0x4c9, NTL),
        (0x4ec, 0x4d9, BAL), (0x501, 0x4f5, NTL), (0x50d, 0x505, NTL),
        (0x530, 0x906, BAL),
    ],
}
GOT = {SLOT: EVENT, 0x64df9f0: 0x5c87d50, 0x64e0ff0: 0x5bb2440, 0x64e1000: 0x5bb35f0,
       0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab, 0x64df830: 0x1680c10, 0x64dffd0: 0x5c9d1a0}


def deps():
    args = dependencies()
    base = Path("work/netting-side-event")
    cmd = ["cargo", "+1.95.0", "build", "-j", "4", "--release", "--offline", "--locked",
           "--manifest-path", "src/node115-overflow-event/Cargo.toml", "--target-dir", str(base)]
    print("RUSTFLAGS=-Cembed-bitcode=yes", *cmd)
    subprocess.run(cmd, check=True, env=dict(os.environ, RUSTFLAGS="-Cembed-bitcode=yes"))
    directory = base / "release/deps"
    lib, = directory.glob("libnode115_overflow_event-*.rlib")
    return args + ["-L", "dependency="+str(directory), "--extern", "node115_overflow_event="+str(lib)]


def source(root):
    src = flat.source(root)
    text = src.read_text()
    text = (text[:text.index("mod qty {")] + (P/"events.rs").read_text() +
            text[text.index('#[path = "', text.index("mod qty {")):])
    text = text.replace("    #[track_caller]\n    fn report(kind: u8);", "")
    src.write_text(text.replace("unsafe { report(0) }", "notional_limit()"))
    math = root/"math.rs"
    text = math.read_text()
    text = text[:text.index("#[inline(always)]")] + text[text.index("#[inline(always)]\nfn balance"):]
    for name, site in [("balance", "balance_limit"), ("move_size", "size_limit"),
                       ("change", "size_change"), ("residual", "size_change"),
                       ("debit", "notional_limit"), ("credit", "notional_limit")]:
        i = text.index("fn "+name+"(")
        j = text.index("\n}", i)
        need("overflow();" in text[i:j], name)
        text = text[:i] + text[i:j].replace("overflow();", "crate::"+site+"();") + text[j:]
    math.write_text(text)
    return src


def edge(ops, pc, branch):
    jump = ops[pc]
    need(jump.mnemonic == branch, "overflow edge")
    addr = pc+jump.size if branch == "jno" else jump.operands[0].imm
    # Follow the straight-line report block. Track only proven zero
    # and Location values. Any other register write kills that fact.
    known = {}
    while True:
        i = ops[addr]
        if i.mnemonic == "call":
            need(known["rdi"] == 0 and known["rsi"] in ops, "report arguments")
            need(i.bytes[:2] == b"\xff\x15" and i.size == 6, "GOT call")
            return ops[known["rsi"]], i
        need(not i.mnemonic.startswith(("j", "ret")), "report interrupted")
        result = None
        if i.mnemonic == "lea" and "rip" in i.op_str:
            result = addr
        elif i.mnemonic == "xor" and i.op_str == "edi, edi":
            result = 0
        elif i.mnemonic == "mov" and i.operands[1].type == 1:
            result = known.get(i.reg_name(i.operands[1].reg))
        for reg in i.regs_access()[1]:
            key = i.reg_name(reg)
            known["r"+key[1:] if key.startswith("e") else key] = result
        addr += i.size


def callers(t, rows, dyn):
    names = set()
    for a, pairs in EDGES.items():
        _, code, refs, _, data = rows[a]
        raw = t.read(a, t.fde_extent(a))
        old = (P/("reader.log" if a == A else "flat.log")).read_text()
        need("object "+code.hex()+"\n" in old and "target "+raw.hex()+"\n" in old, "prior bodies")
        print("unmatched", hex(a), len(code), len(raw), elf.sha(code), elf.sha(raw))
        obj = ELFFile(BytesIO(data))
        fields = {r["offset"]: r for r in refs}
        x, y = decode(code), decode(raw)
        seen, native = set(), set()
        for left, right, loc in pairs:
            branch = {0x1d4: "jno", 0x27d: "jno", 0x1b1: "jne"}.get(left, "jo")
            lea, call = edge(x, left, branch)
            load, dest = edge(y, right, branch)
            site, out = fields[lea.address+3], fields[call.address+2]
            for f, kind in [(site, 2), (out, 9)]:
                need((f["kind"], f["width"], f["addend"]) == (kind, 4, -4), "RELA")
            need(lea.size == load.size == 7 and lea.disp == call.disp == 0, "unplaced")
            names.add(out["symbol"])
            sec = obj.get_section_by_name(site["symbol"])
            r, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
            need((r["r_offset"], r["r_info_type"]) == (0, 1), "Location ABS64")
            sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
            start = sym["st_value"]+r["r_addend"]
            path = obj.get_section(sym["st_shndx"]).data()[start:]
            size, line, col = struct.unpack("<QII", sec.data()[8:])
            need(len(path) >= size and path[:size].endswith(b"/side.rs"), "site")
            suffix, row, expected = LOC[loc]
            need((line, col) == (expected, 5), "arithmetic role")
            n, l, c = struct.unpack("<QII", elf.rodata(t, loc+8, 16))
            need(elf.rodata(t, dyn[loc], n) == ("l1/src/qtys/"+suffix).encode() and (l,c)==(row,1), "site")
            block = bytearray(raw[load.address:dest.address+dest.size])
            def valid(block):
                ins = decode(block)
                return (a+load.address+7+ins[0].disp == loc and
                        a+dest.address+6+ins[dest.address-load.address].disp == SLOT)

            need(valid(block), "two destinations")
            for ins, address in [(load, loc), (dest, SLOT)]:
                end = a+ins.address+ins.size
                need(end+ins.disp == address, "binding")
                for j in range(1, 5):
                    at = end-a-load.address-j
                    block[at] ^= 1
                    need(not valid(block), "corrupt displacement")
                    block[at] ^= 1
            seen.add(call.address+2)
            native.add(dest.address)
            print("edge", branch, hex(left), hex(a+right), "calls", hex(call.address), hex(a+dest.address),
                  "target fields", load.bytes.hex(), dest.bytes.hex(), "site", line, hex(loc), suffix, row)
        need(len(seen) == len(native) == len(pairs), "distinct sites")
        need(seen == {r["offset"] for r in refs if "14overflow_event14overflow_event" in r["symbol"]}, "all RELA")
        need(native == {pc for pc,i in y.items() if i.mnemonic=="call" and a+pc+i.size+i.disp==SLOT}, "all calls")
    print("192 single-byte displacement edits rejected")
    name, = names
    need(dyn[GAP] == dyn[NTL] and elf.rodata(t,GAP,24) == elf.rodata(t,NTL,24), "same site")
    print("shared symbol", name, "same notional file pointer", hex(dyn[GAP]))
    return name


def units(archive):
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if member.startswith("side.node115_overflow_event-"):
            data = subprocess.check_output(["ar", "p", archive, member])
            yield data, ELFFile(BytesIO(data)), elf.functions(data)


def section(objects, name):
    (obj, sym), = [(o, s) for _, o, _ in objects for s in o.get_section_by_name(".symtab").get_symbol_by_name(name) or []
                   if s["st_shndx"] != "SHN_UNDEF"]
    sec = obj.get_section(sym["st_shndx"])
    need(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "section extent")
    return obj, sec


def compare(t, node, objects, name, va, bases):
    (data, (body, refs)), = [(data, f[name]) for data, _, f in objects if name in f]
    obj = uw.Object(data)
    (_, sec, start, size), = [f for f in obj.functions() if name in f[0]]
    frame, target = obj.frame(sec, start), node.frame(va)
    need(len(body) == size == t.fde_extent(va), "extent")
    need(all(target[k] == v for k,v in frame.items() if k != "start"), "unwind")
    raw = t.read(va, size)
    placed = bytearray(body)
    print("function", hex(va), size, "fields", len(refs), "raw", sum(x==y for x,y in zip(body, raw)))
    print("object", body.hex())
    print("target", raw.hex())
    print("frame", frame["cie"].hex(), frame["cfa"].hex(), (frame["lsda"] or b"").hex(), frame["sites"])
    symbols = {}
    for r, base in zip(refs, bases, strict=True):
        k, add, sym = r["offset"], r["addend"], r["symbol"]
        kind = 9 if base in GOT else 4 if base in (0x3cded00, 0x63f0a50) else 2
        need((r["width"], r["kind"]) == (4, kind) and placed[k:k+4] == bytes(4), "field")
        need(symbols.setdefault(sym, base) == base and (base == STATE or add == -4), "symbol")
        struct.pack_into("<i", placed, k, base+add-va-k)
        print("field", hex(k), kind, add, hex(base))
    need(placed == raw, "placed")
    for i in range(size):
        placed[i] ^= 1
        need(placed != raw, "corrupt placement")
        placed[i] ^= 1
    for shift in (-1, 1):
        need(t.read(va+shift, size) != placed, "boundary")
    return body, refs


def chain(t, node, dyn, archive, name):
    objects = list(units(archive))
    for slot, dest in GOT.items():
        need(dyn[slot] == dest, "GOT")
        print("RELATIVE", hex(slot), hex(dest))
    bases = [STATE]*5 + [0x3cded00, STATE, STATE, STATE, VTABLE, 0x648f2b8, 0x64df9f0,
                        STATE, STATE, 0x64e0ff0, STATE, STATE, 0x648f4e0, 0x64df520, STATE,
                        0x64e1000, STATE, 0x63f0a50, STATE, 0x64e1000, 0x64df4c0]
    body, refs = compare(t, node, objects, name, EVENT, bases)
    for idx, marker in [(0,"6EVENTS"), (5,"AdaptiveMap"), (11,"Once4call"), (14,"lock_exclusive_slow"),
                        (18,"panic_const_add_overflow"), (20,"unlock_exclusive_slow"),
                        (22,"_Unwind_Resume"), (25,"panic_in_cleanup")]:
        need(marker in refs[idx]["symbol"], marker)
    insert = refs[5]["symbol"]
    (code, _), = [f[insert] for _, _, f in objects if insert in f]
    need((len(code), t.fde_extent(0x3cded00)) == (1187, 1177), "map gap")
    print("unmatched insert", hex(bases[5]), len(code), elf.sha(code), elf.sha(t.read(bases[5],1177)))
    methods = {}
    for idx, size, slots in [(0, 48, {0: INIT}), (9, 40, {24: SHIM, 32: FORCE})]:
        base = bases[idx]
        obj, sec = section(objects, refs[idx]["symbol"])
        data = sec.data()
        need(len(data) == size and data == elf.rodata(t, base, size), "unplaced data")
        names = dict(pointers(obj, sec))
        need(names.keys() == slots.keys(), "object ABS64")
        need({k: dyn[base+k] for k in range(size) if base+k in dyn} == slots, "relative")
        print("data", hex(base), data.hex())
        for off, addr in slots.items():
            print("pointer", hex(base+off), hex(addr), names[off].split("17h")[0])
            edges = [] if addr == INIT else [0x648f2d0, 0x64df830, 0x64dffd0]
            methods[addr] = compare(t, node, objects, names[off], addr, edges)
    # Swapping only the two vtable destinations preserves the unplaced
    # bodies, but fails the data comparison against the dynamic relocations.
    need((dyn[VTABLE+24], dyn[VTABLE+32]) != (FORCE, SHIM), "swapped methods")
    need(methods[SHIM] == methods[FORCE] and t.read(SHIM,87) != t.read(FORCE,87), "twins")
    print("two placements of one shim body, one initializer, one recorder")


def check(root, args, t, node, dyn):
    src = source(root)
    subprocess.run(RUST+args+[src, "--out-dir", root], check=True)
    archive = root/"libside.a"
    rows, _ = reader.bind_archive(archive)
    name = callers(t, rows, dyn)
    chain(t, node, dyn, archive, name)


def main():
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    sec = t.secs[".rela.dyn"]
    dyn = {o:v for o,k,v in struct.iter_unpack("<QQq", elf.rodata(t,sec["addr"],sec["size"])) if k==8}
    args = deps()
    print(*RUST, "<locked dependencies> <tmp>/side.rs --out-dir <tmp>")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        first, repeat = StringIO(), StringIO()
        with redirect_stdout(first):
            check(Path(tmp)/"one", args, t, node, dyn)
        with redirect_stdout(repeat):
            check(Path(tmp)/"two", args, t, node, dyn)
        need(first.getvalue() == repeat.getvalue(), "repeat")
        print(first.getvalue(), end="")
        print("two builds agree")


if __name__ == "__main__":
    main()
