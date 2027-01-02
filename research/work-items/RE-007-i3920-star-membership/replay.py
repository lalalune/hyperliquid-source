"""RE-007 #3920. Whole-FDE check of the #115 DEX approval membership method."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_R14, X86_REG_RSP, X86_OP_MEM, X86_OP_REG

ITEMS = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ITEMS / "RE-010-dex-cap-tree"))
from tree import ELFFile, bp, digest, eh_frame_records, read, require, unwind

FIELDS = runpy.run_path(str(ITEMS / "RE-010-dex-hip3-visitor/census.py"))
fields, flip = FIELDS["fields"], FIELDS["flipped"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REF = ITEMS / "RE-007-i3916-dex-user-switch"
CRATE = Path("src/node115-dex-registry-user-switch")
EXE = "dex-registry-user-switch"
NATIVE = ITEMS / "RE-002-node115-jemalloc-source-link/linked-comparison.json"
PINS = {
    REF / "body.bin": "2f0e1c5080dbbf30459b92f3ef277bedc6027b7ab88f9aa6d9b23508ef0adb3b",
    REF / "records.json": "650c634ffd0182385079c9f4d777f5e09ef06a75604002a236c8e883127203ea",
    CRATE / "src/main.rs": "960f99b7b8d0a900909514a940b4d7e8f83b1521490cdcf0b4c0ecb1c64eba7e",
    CRATE / "base/src/l1_map.rs": "c4ed44f6483a084ee26d238bdef140f7f05ab1aaa7e39cfd87e70f264ebf5fa3",
    CRATE / "Cargo.toml": "ce19a4f96b0626d652b6a0f3e96bf889a843c691d080bb6afcb273bbe7f5839a",
    CRATE / "Cargo.lock": "51073df7d4f22d364a94752a7c8bd9be728594f53234d9e4e6ad9b2d4be1a08f",
    NATIVE: "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0",
}
START, END = 0x448cd50, 0x448d086
RING, ENTRY, INSERT = 0x455ada0, 0x3cd1190, 0x3f16e60
ALLOC, ERROR, OVERFLOW, OOM = 0x6355830, 0x141e264, 0x141e280, 0x141e251
MEMCMP, RESUME = 0x64dfb50, 0x63f0a50
NAMES = {
    START: "8set_user", ALLOC: "_rjem_malloc", ERROR: "7raw_vec12handle_error",
    OVERFLOW: "7raw_vec17capacity_overflow", OOM: "5alloc18handle_alloc_error",
    0x1680e80: "9panic_fmt", 0x5c827a0: "___rust_alloc_error_handler",
    RING: "16binary_search_by", ENTRY: "5entry", INSERT: "10or_default",
    0x3dca7a0: "9from_iter", 0x390e8f0: "10dying_next", 0x3884440: "8IntoIter",
    0x635de30: "_rjem_sdallocx", 0x370bc10: "12insert_entry", 0x454e0d0: "10insert_mut",
    0x1680bd0: "13expect_failed",
}
GOT = {
    0x64e7c98: START, 0x64e7c88: 0x448d1f0, 0x64e7c90: 0x448d3b0, 0x64e6ad8: 0x446b3f0,
    0x64df480: ALLOC, 0x64df498: ERROR, 0x64df6b0: OVERFLOW, 0x64df490: OOM,
    0x64df6b8: 0x1680e80, 0x64df6a8: 0x5c827a0, 0x64df4a0: 0x635de30,
    0x64df770: 0x1680bd0, 0x64efa28: 0x5cad7b0,
}
LITERALS = {0x456d73: b"capacity overflow", 0x7c624d: b"Out of bounds access"}
# Each tuple is (offset, symbol or GOT base), with a signed RELA addend of -4.
SITES = {
    START: [(0x87, MEMCMP), (0x1a3, MEMCMP), (0x205, RING), (0x222, RING),
            (0x28f, 0x64df480), (0x2f6, ENTRY), (0x2fe, INSERT), (0x332, 0x64df498)],
    RING: [(i, MEMCMP) for i in (0x44, 0x102, 0x13e, 0x1d2, 0x212)],
    ENTRY: [(0xc5, 0x3dca7a0), (0x147, 0x390e8f0), (0x182, RING), (0x1d3, 0x3884440),
            (0x26f, 0x64df4a0), (0x2c7, 0x390e8f0), (0x307, MEMCMP), (0x440, RESUME), (0x45b, RESUME)],
    INSERT: [(0x67, 0x370bc10), (0xa8, 0x454e0d0), (0xf1, 0x7c624d), (0xf8, 0x647dc88), (0x103, 0x64df770)],
    ERROR: [(11, 0x64df6b0), (17, 0x64df490)],
    OVERFLOW: [(7, 0x456d73), (14, 0x63f3cf0), (25, 0x64df6b8)],
    OOM: [(15, 0x64df6a8)],
}
CALLERS = [(0x2c4d2f0, 0x2c4d884), (0x55b8420, 0x55b89b4), (0x55b93f0, 0x55b9984)]


def kind(a):
    if a in GOT or a == MEMCMP:
        return 9
    if a in NAMES or a == RESUME:
        return 4
    return 2


def imports(elf):
    names = {}
    for table in (".rela.dyn", ".rela.plt"):
        section = elf.get_section_by_name(table)
        symbols = elf.get_section(section["sh_link"])
        for o, k, a in struct.iter_unpack("<QQq", section.data()):
            if (k & 0xffffffff) in (6, 7):
                name = symbols.get_symbol(k >> 32).name
                if name in ("memcmp", "_Unwind_Resume"):
                    require(a == 0, "external addend")
                    names[o] = (name, k & 0xffffffff)
    return names


def resume(elf, va):
    entry = read(elf, va, 6, ".plt")
    require(entry[:2] == b"\xff\x25", "PLT jump")
    return base(entry, va, 2)


def relative(elf):
    return {o: a for o, k, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}


def base(b, va, i, add=-4):
    return va+i+struct.unpack_from("<i", b, i)[0]-add


def inspect_callers(node, frames):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    records = {}
    lookup = GOT[0x64e6ad8]
    require(frames[lookup]["end"] == 0x446b461 and read(node, lookup+11, 11, ".text").hex() ==
            "4869de1005000048035f08", "row index times 0x510 plus table base")
    for va, site in CALLERS:
        f = frames[va]
        body = read(node, va, f["end"]-va, ".text")
        require(len(body) == 4040, "caller FDE")
        insns = {op.address: op for op in decoder.disasm(body, va)}
        # The last three methods share a calling convention and common result branch.
        for pc, slot in [(site-98, 0x64e7c88), (site-49, 0x64e7c90), (site, 0x64e7c98)]:
            lookup = bytes(insns[pc-25].bytes)
            call = bytes(insns[pc].bytes)
            require(call[:2] == lookup[:2] == b"\xff\x15" and base(call, pc, 2) == slot and
                    base(lookup, pc-25, 2) == 0x64e6ad8 and
                    base(flip(call, 2), pc, 2) != slot, "caller GOT")
            require(body[pc-va-41:pc-va-25].hex() == "0fb69c2458010000488bbc2490000000" and
                    body[pc-va-19:pc-va].hex() == "0fb6cb488d7c2410488d9424300100004889c6", "arguments")
            if pc != site:
                jump = insns[pc+6]
                require(jump.mnemonic == "jmp" and jump.operands[0].imm == site+6, "shared exit")
        fail = site+24
        require(bytes(insns[site+6].bytes).hex() == "66817c2410a201" and
                insns[site+13].mnemonic == "jne" and insns[site+13].operands[0].imm == fail and
                bytes(insns[site+15].bytes).hex() == "41c6060e", "success tag")
        registers, copies = {}, {}
        pc = fail
        for _ in range(14):
            op = insns[pc]
            dst, src = op.operands
            require(op.mnemonic in ("movaps", "movdqa") and dst.size == src.size == 16, "copy lane")
            if dst.type == X86_OP_REG:
                require(src.type == X86_OP_MEM and src.mem.base == X86_REG_RSP, "source")
                registers[dst.reg] = src.mem.disp
            else:
                require(dst.type == X86_OP_MEM and dst.mem.base == X86_REG_R14 and src.type == X86_OP_REG, "dest")
                copies[dst.mem.disp] = registers[src.reg]
            pc += op.size
        require(copies == {i: i for i in range(16, 128, 16)} and
                bytes(insns[pc].bytes).hex() == "41c6060f", "error storage")
        records[hex(va)] = dict(frame=f, site=site, call=call.hex(), failure=fail,
                                block_sha256=digest(body[site-139-va:pc+4-va]))
    return records


def elf(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def image(build):
    linked = elf(build / "release" / EXE)
    symbols = {}
    for s in linked.get_section_by_name(".symtab").iter_symbols():
        if s.name and isinstance(s["st_shndx"], int):
            symbols.setdefault(s.name, []).append(s)
    rows = [r for r in (build / "map").read_text().splitlines() if ":(.text." in r]
    results = {}

    def resolve(va, row):
        pc, _, size, _, spec = row.split(None, 4)
        pc, size = int(pc, 16), int(size, 16)
        path, section = spec[:-1].split(":(")
        if va == ALLOC:
            archive, = sorted((build / "release/deps").glob("libtikv_jemalloc_sys-*.rlib"))
            require(path.endswith(archive.name+"(jemalloc.pic.o)"), "native archive")
            path, = sorted(build.glob("release/build/tikv-jemalloc-sys-*/out/build/src/jemalloc.pic.o"))
            require(subprocess.check_output(["ar", "p", archive, path.name]) == path.read_bytes(), "member")
        obj = elf(Path(path))
        sec = obj.get_section_by_name(section)
        name = section.removeprefix(".text.unlikely.").removeprefix(".text.")
        symbol, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name == name]
        placed, = symbols[name]
        require(placed["st_value"] == pc and symbol["st_value"] == 0 and symbol["st_size"] ==
                sec.data_size == size == placed["st_size"] and symbol["st_info"]["type"] ==
                placed["st_info"]["type"] == "STT_FUNC" and
                obj.get_section(symbol["st_shndx"]).name == section, "map coverage")
        results[pc] = va, obj, sec, name
        return pc

    for va in (START, ERROR, OOM, OVERFLOW, ALLOC):
        row, = [r for r in rows if r.endswith(NAMES[va]+")")]
        root = resolve(va, row)
        if va == START:
            _, obj, sec, _ = results[root]
            for (r, _), (i, dest) in zip(fields(obj, sec), SITES[va], strict=True):
                if dest not in (ENTRY, RING, INSERT):
                    continue
                sym, = symbols[r["symbol"]]
                pc = sym["st_value"]
                require(NAMES[dest] in r["symbol"] and sym["st_info"]["type"] == "STT_FUNC",
                        "membership helper symbol")
                row, = [z for z in rows if int(z.split()[0], 16) == pc and int(z.split()[2], 16) > 0]
                require(resolve(dest, row) == pc, "membership helper binding")
    return linked, symbols, results


def check_native(linked, symbols, pc, b, final, t, pairs):
    rec, = [x for x in json.loads(NATIVE.read_bytes())["records"] if x["start"] == ALLOC]
    ref, = rec["builds"]
    require(digest(b) == rec["unlinked_sha256"] and digest(t) == rec["sha256"], "jemalloc pin")
    tls, = [s for s in linked.iter_segments() if s["p_type"] == "PT_TLS"]
    require(tls["p_memsz"] % tls["p_align"] == 0, "TLS alignment")
    for (r, _), (i, k, name, target, add) in zip(pairs, ref["fields"], strict=True):
        require((r["offset"], r["kind"], r["symbol"], r["addend"]) == (i, k, name, add), "native field")
        sym, = symbols[name]
        if k == 22:
            require(sym["st_info"]["type"] == "STT_TLS" and name == "_rjem_je_tsd_tls" and
                    struct.unpack_from("<i", final, i)[0] == sym["st_value"]-tls["p_memsz"] and
                    struct.unpack_from("<i", t, i)[0] == target == -4264, "native TLS")
        else:
            require(k in (42, 4) and base(t, ALLOC, i, add) == target and
                    base(final, pc, i, add) == sym["st_value"], "native edge")
            if k == 42:
                r["relaxation"] = "gotpcrelx-mov-lea"
        r["target_base"] = target


def check_location(node, linked, rel, local, addr, part, obj):
    buf = part.data()
    require(len(buf) == 24 and buf == read(node, 0x63f3cf0, 24, ".data.rel.ro") ==
            read(linked, addr, 24, ".data.rel.ro"), "capacity Location")
    (ptr, section), = fields(obj, part)
    n, line, col = struct.unpack_from("<QII", buf, 8)
    start = ptr["symbol_offset"]+ptr["addend"]
    require((ptr["kind"], ptr["offset"], n, line, col) == (1, 0, 80, 28, 5) and
            rel[0x63f3cf0] == 0x44a7ae and section.data()[start:start+n] ==
            read(node, 0x44a7ae, n, ".rodata") == read(linked, local[addr], n, ".rodata"), "raw_vec path")


def inserted_location(node, rel, part, obj):
    (ptr, path), = fields(obj, part)
    n, line, col = struct.unpack_from("<QII", part.data(), 8)
    start = ptr["symbol_offset"]+ptr["addend"]
    origin = path.data()[start:start+n]
    expected = read(node, 0x647dc88, 24, ".data.rel.ro")
    require((ptr["kind"], ptr["offset"]) == (1, 0) and origin.endswith(b"l1_map.rs") and
            (n, line, col) != (24, 64, 17) and rel[0x647dc88] == 0x4402cd and
            struct.unpack_from("<QII", expected, 8) == (24, 64, 17) and
            read(node, 0x4402cd, 24, ".rodata") == b"base/src/l1_map/entry.rs", "entry location")
    return dict(source=origin.decode(), line=line, column=col, target=[0x4402cd, 24, 64, 17])


def check_sources(node, frames, calls, build):
    linked, symbols, functions = image(build)
    rel, local = relative(node), relative(linked)
    external = imports(linked)
    records = []
    # Keep the same-link result whether or not it matches. The alternative is a separate object.
    other = elf(build / "layout.o")
    standalone, = [s for s in other.iter_sections() if s.name.startswith(".text.") and "10or_default" in s.name]
    standalone_name = standalone.name.removeprefix(".text.")
    helper, = [s for s in other.get_section_by_name(".symtab").iter_symbols() if s.name == standalone_name]
    require(helper["st_size"] == standalone.data_size and helper["st_value"] == 0 and
            helper["st_info"]["type"] == "STT_FUNC" and
            other.get_section(helper["st_shndx"]).name == standalone.name, "standalone helper")
    functions[None] = INSERT, other, standalone, standalone_name
    for pc, (va, obj, sec, name) in functions.items():
        fr = frames[va]
        source = sec.data()
        n = len(source)
        target = read(node, va, fr["end"]-va, ".text")
        final = read(linked, pc, n, ".text") if pc else None
        pairs = list(fields(obj, sec))
        mask = [r for r, _ in pairs]
        if pc and va != ALLOC:
            require(bp.compare(source, final, mask)["relocation_qualified"],
                    ("object to link", hex(va)))
        if n != len(target):
            require(pc and va == INSERT and n == 285, ("extent", hex(va), n, len(target)))
            records.append(dict(frame=fr, symbol=name, start=va, length=n, exact=False,
                                source_body_sha256=digest(source), standalone=False))
            print(hex(va), "linked default extent differs", n, "vs", len(target))
            continue
        if va == ALLOC:
            check_native(linked, symbols, pc, source, final, target, pairs)
            require(bp.compare(source, final, mask)["relocation_qualified"], "linked native")
        else:
            for (r, part), (i, a) in zip(pairs, SITES[va], strict=True):
                require((r["offset"], r["kind"], r["addend"]) == (i, kind(a), -4) and
                        source[i:i+4] == bytes(4) and base(target, va, i) == a, ("RELA", hex(va), r, i, a))
                addr = base(final, pc, i) if pc else None
                if a == MEMCMP:
                    require(external[addr] == ("memcmp", 6) and r["symbol"] == "memcmp", "memcmp")
                elif a == RESUME:
                    require(external[resume(linked, addr)] == ("_Unwind_Resume", 7) and
                            r["symbol"] == "_Unwind_Resume", "cleanup")
                elif a in GOT:
                    dest = GOT[a]
                    require(NAMES[dest] in r["symbol"] and rel[a] == dest, "GOT binding")
                    if pc:
                        sym, = symbols[r["symbol"]]
                        require(local[addr] == sym["st_value"], "linked GOT destination")
                        if dest in (ALLOC, ERROR, OOM, OVERFLOW):
                            require(functions[local[addr]][0] == dest, "linked GOT helper")
                elif a in NAMES:
                    require(NAMES[a] in r["symbol"] and a in frames, ("helper name", hex(a), r["symbol"]))
                    if pc:
                        spec = r["symbol"].removeprefix(".text.")
                        require(any(s["st_value"] == addr for s in symbols[spec]), "linked PLT32")
                        if a in (RING, ENTRY, INSERT):
                            require(functions[addr][0] == a, "linked function")
                elif a == 0x63f3cf0:
                    check_location(node, linked, rel, local, addr, part, obj)
                elif a == 0x647dc88:
                    r["location"] = inserted_location(node, rel, part, obj)
                else:
                    literal = LITERALS[a]
                    off = r["symbol_offset"]
                    require(part.data()[off:off+len(literal)] == literal and
                            (not pc or read(linked, addr, len(literal), ".rodata") == literal), "literal")
                r.update(target_base=a, target_destination=GOT.get(a, a))
        cmp = bp.compare(source, target, mask)
        require(cmp["relocation_qualified"], ("object to target", hex(va), cmp["non_relocation_difference_offsets"]))
        require(not bp.compare(source, flip(target, 0), mask)["relocation_qualified"], "entry mutation")
        u = unwind(node, fr, name, obj, sec)
        for r in mask:
            r["symbol"] = re.sub(r"anon\.[0-9a-f]{32}", "anon", r["symbol"])
        records.append(dict(frame=fr, symbol=name, start=va, standalone=pc is None, exact=True,
                            comparison=cmp, relocations=mask, source_body_sha256=digest(source),
                            target_body_sha256=digest(target), unwind=u))
        print(hex(va), "standalone" if not pc else "linked", "raw", cmp["raw_equal_bytes"], n,
              "fixed", cmp["non_relocation_bytes"], "fields", len(mask), "CFI",
              "LSDA" if fr["lsda"] else "no LSDA")
    control = elf(build / "control.o")
    sec, = [s for s in control.iter_sections() if s.name.startswith(".text.") and "8set_user" in s.name]
    c = bp.compare(sec.data(), read(node, START, END-START, ".text"), [r for r, _ in fields(control, sec)])
    negative = dict(source_body_sha256=digest(sec.data()), comparison=c)
    require(c["non_relocation_difference_offsets"] == [642] and
            negative["source_body_sha256"] == "8ec3f89c8978720a807b9a395fdc4d31d7392438fe09c069841b8a895a49c46d",
            "cap control")
    print("strictly greater cap control", c["equal_non_relocation_bytes"], "fixed, differences",
          c["non_relocation_difference_offsets"])
    for binary, expected in ((build / "control", 3), (build / "release" / EXE, 0)):
        run = subprocess.run([binary], capture_output=True, text=True)
        result = run.stdout.strip()
        require(run.returncode == int(bool(expected)) and run.stderr == "" and
                result == f"unavailable 6 full 6 success 292 differences {expected}", ("approval oracle", result))
        print(binary.name, result)
    inputs = {p: digest((HERE / p).read_bytes()) for p in ("build.py", "layout.rs", "oracle.rs")}
    return dict(target_sha256=SHA, records=records, callers=calls, inputs=inputs, control=negative)


def replay(node, frames, calls, report):
    require(report["target_sha256"] == SHA and calls == report["callers"], "target and callers")
    require(all(digest((HERE / p).read_bytes()) == value for p, value in report["inputs"].items()), "inputs")
    t = read(node, START, END-START, ".text")
    b = (REF / "body.bin").read_bytes()
    ref, = json.loads((REF / "records.json").read_bytes())["functions"]
    rec, = [r for r in report["records"] if r["start"] == START]
    require(rec["source_body_sha256"] == digest(b) == ref["source_sha256"] and
            rec["target_body_sha256"] == digest(t) == ref["target_body_sha256"] and
            (ref["start"], ref["end"]) == (START, END), "registered source")
    exact = [r for r in report["records"] if r["exact"]]
    require(sorted(r["start"] for r in exact) == sorted([*SITES, ALLOC]), "helper coverage")
    cfi_controls = 0
    lsda_controls = 0
    for row in exact:
        va = row["start"]
        fr = frames[va]
        require(row["frame"] == fr and row["target_body_sha256"] ==
                digest(read(node, va, fr["end"]-va, ".text")), "helper target")
        src, dst, lsda = row["unwind"]
        src, dst = bytes.fromhex(src), bytes.fromhex(dst)
        n = 21 if lsda else 17
        require((lsda is not None) == bool(fr["lsda"]) and
                dst == read(node, fr["fde"], len(dst), ".eh_frame") and
                src[12:17] == dst[12:17] and abs(len(src)-len(dst)) in (0, 4), "saved FDE")
        equal_cfi = lambda obj: obj[n:].rstrip(b"\0") == dst[n:].rstrip(b"\0")
        require(equal_cfi(src) and all(not equal_cfi(flip(src, i)) for i in range(n, len(src))), "saved CFI")
        cfi_controls += len(src)-n
        if lsda:
            data = bytes.fromhex(lsda)
            target = read(node, fr["lsda"], len(data), ".gcc_except_table")
            require(data == target and all(flip(data, i) != target for i in range(len(data))) and va == ENTRY,
                    "entry LSDA")
            lsda_controls += len(data)
        if va != ALLOC:
            code = read(node, va, fr["end"]-va, ".text")
            for r, (i, a) in zip(row["relocations"], SITES[va], strict=True):
                require((r["offset"], r["kind"], r["width"], r["addend"], r["target_base"]) ==
                        (i, kind(a), 4, -4, a) and base(code, va, i) == a and
                        r["target_destination"] == GOT.get(a, a), "saved destination")
    mask = rec["relocations"]
    cmp = bp.compare(b, t, mask)
    require(cmp == rec["comparison"] == bp.compare(b, t, ref["relocations"]) and
            cmp["relocation_qualified"] and cmp["non_relocation_bytes"] == 790 and
            cmp["raw_equal_bytes"] == 792 and len(mask) == 8, "registered fields")
    placed = bytearray(b)
    for j, (r, old, (i, a)) in enumerate(zip(mask, ref["relocations"], SITES[START], strict=True)):
        require(all(r[k] == old[k] for k in ("offset", "kind", "width", "addend")) and
                b[i:i+4] == bytes(4), "changed compiler field")
        struct.pack_into("<i", placed, i, a-4-START-i)
        require(not bp.compare(b, t, mask[:j]+mask[j+1:])["relocation_qualified"], "missing RELA")
        altered = flip(t, i)
        require(bp.compare(b, altered, mask)["relocation_qualified"] and
                base(altered, START, i) != a, "incorrect link target")
    require(placed == t, "exact placement")
    # Both eight-byte immediates overlap in the allocated fourteen-byte message.
    require(b[0x29e:0x2a6] == b"ny users" and b[0x2ac:0x2b4] == b"too many", "message constants")
    fixed = set(range(len(b))) - {j for r in mask for j in range(r["offset"], r["offset"]+4)}
    for i in fixed:
        require(not bp.compare(b, flip(t, i), mask)["relocation_qualified"], "fixed-byte corruption")
    for va, literal in LITERALS.items():
        require(read(node, va, len(literal), ".rodata") == literal, "helper string")
    print("node #115", SHA)
    print("membership 0x448cd50..0x448d086 raw 792/822 fixed 790/790 placed 822/822")
    print("790 fixed-byte, eight omitted and eight redirected field controls passed")
    print(cfi_controls, "CFI and", lsda_controls, "LSDA byte controls passed")
    print("three caller branches via 0x64e7c98, shared lookup via 0x64e6ad8, three 112-byte error copies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", type=Path)
    args = parser.parse_args()
    for path, value in PINS.items():
        require(digest(path.read_bytes()) == value, str(path))
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "node #115")
    node = ELFFile(io.BytesIO(raw))
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    f = frames[START]
    require((f["end"], f["fde"], f["cie"], f["lsda"]) == (END, 0xebd300, 0xca6ed8, None), "membership FDE")
    slots = relative(node)
    require(all(slots[a] == v and v in frames for a, v in GOT.items()), "node RELATIVE")
    external = imports(node)
    require(external[MEMCMP] == ("memcmp", 6) and external[resume(node, RESUME)] == ("_Unwind_Resume", 7),
            "node imports")
    calls = inspect_callers(node, frames)
    if args.build:
        report = check_sources(node, frames, calls, args.build.resolve())
    else:
        require(not args.write, "writing requires the build")
        report = json.loads((HERE / "census.json").read_bytes())
    replay(node, frames, calls, report)
    data = (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()
    if args.write:
        args.write.mkdir(parents=True, exist_ok=True)
        (args.write / "census.json").write_bytes(data)
    else:
        require(data == (HERE / "census.json").read_bytes(), "changed report")
    print("census", digest(data))


if __name__ == "__main__":
    main()
