"""RE-007 #3920. Whole-FDE check of the #115 reserve deployment gate."""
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
from capstone.x86 import X86_REG_RSP, X86_OP_MEM, X86_OP_REG

ITEMS = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ITEMS / "RE-010-dex-cap-tree"))
from tree import ELFFile, bp, digest, eh_frame_records, read, require, unwind

FIELDS = runpy.run_path(str(ITEMS / "RE-010-dex-hip3-visitor/census.py"))
fields, flip = FIELDS["fields"], FIELDS["flipped"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ORACLE = ITEMS / "RE-007-i3920-register-asset-handler/oracle.tsv"
NATIVE = ITEMS / "RE-002-node115-jemalloc-source-link/linked-comparison.json"
EXT = Path("src/dex-registry/identity/clearinghouses_names/ext")
PINS = {
    ORACLE: "64c2461692906ad7a579249a574c4c6238ee62cf23345711ce62fc280aab15b0",
    NATIVE: "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0",
    EXT / "src/lib.rs": "60448e04ed08154610b177acecde7efdd67324934c5b5f98ab3e83a98568b8eb",
    EXT / "Cargo.toml": "06c8432391e1a58329f0f09af26dc46cf0b0725e835dbbbe7071b3fa1e6bab48",
}
START, END = 0x45294a0, 0x45295a4
ALLOC, ERROR, OVERFLOW, OOM = 0x6355830, 0x141e264, 0x141e280, 0x141e251
NAMES = {START: "13check_reserve", ALLOC: "_rjem_malloc", ERROR: "7raw_vec12handle_error",
         OVERFLOW: "7raw_vec17capacity_overflow", OOM: "5alloc18handle_alloc_error",
         0x1680e80: "9panic_fmt", 0x5c827a0: "___rust_alloc_error_handler"}
GOT = {0x64e7c50: START, 0x64df480: ALLOC, 0x64df498: ERROR, 0x64df6b0: OVERFLOW,
       0x64df490: OOM, 0x64df6b8: 0x1680e80, 0x64df6a8: 0x5c827a0}
MAIN, LIMIT = 0x7d3c12, 0x458640
LITERALS = {MAIN: b"reserve deployments not available for main dex",
            LIMIT: b"no reserve deployments remaining", 0x456d73: b"capacity overflow"}
# Each row is (offset, symbol or GOT base, RELA addend).
SITES = {
    START: [(22, 0x64df480, -4), (38, MAIN, 26), (49, MAIN, 12), (60, MAIN, -4),
            (168, 0x64df480, -4), (180, LIMIT, 12), (191, LIMIT, -4),
            (240, 0x64df498, -4), (256, 0x64df498, -4)],
    ERROR: [(11, 0x64df6b0, -4), (17, 0x64df490, -4)],
    OVERFLOW: [(7, 0x456d73, -4), (14, 0x63f3cf0, -4), (25, 0x64df6b8, -4)],
    OOM: [(15, 0x64df6a8, -4)],
}
CALLERS = [(0x2c46270, 0x2c463c6, 0x2c46a9d), (0x55aa140, 0x55aa2a4, 0x55aa994),
           (0x55ab210, 0x55ab374, 0x55aba64)]


def relative(elf):
    return {o: a for o, k, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}


def base(b, va, i, add=-4):
    return va+i+struct.unpack_from("<i", b, i)[0]-add


def inspect_callers(node, frames):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    records = {}
    for va, site, fail in CALLERS:
        f = frames[va]
        body = read(node, va, f["end"]-va, ".text")
        insns = {op.address: op for op in decoder.disasm(body, va)}
        call = bytes(insns[site].bytes)
        require(call[:2] == b"\xff\x15" and base(call, site, 2) == 0x64e7c50 and
                base(flip(call, 2), site, 2) != 0x64e7c50, "caller GOT")
        require(bytes(insns[site-5].bytes).hex() == "488d7c2430" and
                bytes(insns[site+6].bytes).hex() == "66817c2430a201" and
                insns[site+13].mnemonic == "jne" and insns[site+13].operands[0].imm == fail, "success tag")
        # Follow all seven aligned 16-byte copies on the failed check.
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
                require(dst.type == X86_OP_MEM and dst.mem.base == X86_REG_RSP and src.type == X86_OP_REG, "dest")
                copies[dst.mem.disp] = registers[src.reg]
            pc += op.size
        require(copies == {i+0xc0: i+0x30 for i in range(0, 112, 16)}, "error storage")
        records[hex(va)] = dict(frame=f, site=site, call=call.hex(), failure=fail,
                                copy_sha256=digest(body[fail-va:pc-va]))
    return records


def elf(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def image(build):
    linked = elf(build / "release/reserve_gate")
    symbols = {}
    for s in linked.get_section_by_name(".symtab").iter_symbols():
        if s.name and isinstance(s["st_shndx"], int):
            symbols.setdefault(s.name, []).append(s)
    rows = [r for r in (build / "map").read_text().splitlines() if ":(.text." in r]
    results = {}
    for va in (START, ERROR, OOM, OVERFLOW, ALLOC):
        row, = [r for r in rows if r.endswith(NAMES[va]+")")]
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
        results[va] = pc, obj, sec, name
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


def check_sources(node, frames, callers, build):
    linked, symbols, functions = image(build)
    rel, local = relative(node), relative(linked)
    records, helpers = [], {}
    for va, (pc, obj, sec, name) in functions.items():
        fr = frames[va]
        source = sec.data()
        n = len(source)
        require(n == fr["end"]-va and fr["lsda"] is None, ("extent", hex(va)))
        target, final = read(node, va, n, ".text"), read(linked, pc, n, ".text")
        pairs = list(fields(obj, sec))
        mask = [r for r, _ in pairs]
        if va == ALLOC:
            check_native(linked, symbols, pc, source, final, target, pairs)
        else:
            for (r, objdata), (i, a, add) in zip(pairs, SITES[va], strict=True):
                require((r["offset"], r["kind"], r["addend"]) == (i, 9 if a in GOT else 2, add) and
                        source[i:i+4] == bytes(4) and base(target, va, i, add) == a, "RELA")
                addr = base(final, pc, i, add)
                if a in GOT:
                    dest = GOT[a]
                    sym, = symbols[r["symbol"]]
                    require(NAMES[dest] in r["symbol"] and rel[a] == dest and
                            local[addr] == sym["st_value"], "GOT binding")
                    if dest in functions:
                        require(local[addr] == functions[dest][0], "callee address")
                elif a == 0x63f3cf0:
                    check_location(node, linked, rel, local, addr, objdata, obj)
                else:
                    literal = LITERALS[a]
                    off = r["symbol_offset"]
                    require(objdata.data()[off:off+len(literal)] == literal ==
                            read(linked, addr, len(literal), ".rodata"), "compiler literal")
                r.update(target_base=a, target_destination=GOT.get(a, a+add+4))
        cmp = bp.compare(source, target, mask)
        require(cmp["relocation_qualified"] and bp.compare(source, final, mask)["relocation_qualified"],
                ("object, link and node", hex(va), cmp["non_relocation_difference_offsets"]))
        require(not bp.compare(source, flip(target, 0), mask)["relocation_qualified"], "entry mutation")
        u = unwind(node, fr, name, obj, sec)
        for r in mask:
            r["symbol"] = re.sub(r"anon\.[0-9a-f]{32}", "anon", r["symbol"])
        item = dict(frame=fr, symbol=name, start=va, end=va+n, comparison=cmp, relocations=mask,
                    source_body_sha256=digest(source), target_body_sha256=digest(target), unwind=u)
        print(hex(va), "raw", cmp["raw_equal_bytes"], n, "fixed", cmp["non_relocation_bytes"],
              "fields", len(mask), "CFI verified, no LSDA")
        if va == START:
            item.update(source_offset=0)
            records.append(item)
            gate = source
        else:
            helpers[hex(va)] = item
    control = elf(build / "control.o")
    s, = [x for x in control.iter_sections() if x.name.startswith(".text.") and "13check_reserve" in x.name]
    c = bp.compare(s.data(), read(node, START, END-START, ".text"), [r for r, _ in fields(control, s)])
    require(c["non_relocation_difference_offsets"] == [99, 100, 101, 102, 103, 105, 106, 107] and
            digest(s.data()) == "c24baca9bb6fcb36e5e92203b7914e19e008ce7b004528772fca138297028e93", "load control")
    print("late counter load", c["equal_non_relocation_bytes"], "fixed, differences",
          c["non_relocation_difference_offsets"])
    for binary in (build / "control", build / "release/reserve_gate"):
        run = subprocess.check_output([binary, ORACLE], text=True).strip()
        require(run == "reserve grid 1482 allowed 765 main 6 exhausted 711", "Rust oracle")
        print(binary.name, run)
    inputs = {p: digest((HERE / p).read_bytes()) for p in ("Cargo.toml", "Cargo.lock", "gate.rs", "oracle.rs")}
    return dict(target_sha256=SHA, records=records, helpers=helpers, callers=callers, inputs=inputs,
                control=dict(source_sha256=digest(s.data()), comparison=c)), gate


def replay(node, frames, callers, report, b):
    rec, = report["records"]
    t = read(node, START, END-START, ".text")
    require(report["target_sha256"] == SHA and callers == report["callers"] and rec["frame"] == frames[START]
            and rec["start"] == START and rec["end"] == END and rec["source_offset"] == 0 and
            rec["source_body_sha256"] == digest(b) and rec["target_body_sha256"] == digest(t), "reader pin")
    require(all(digest((HERE / p).read_bytes()) == value for p, value in report["inputs"].items()), "source pins")
    mask = rec["relocations"]
    cmp = bp.compare(b, t, mask)
    require(cmp == rec["comparison"] and cmp["relocation_qualified"] and
            cmp["non_relocation_bytes"] == 224 and len(mask) == 9, "fixed bytes")
    fde, placed_fde, lsda = rec["unwind"]
    src, dst = bytes.fromhex(fde), bytes.fromhex(placed_fde)
    require(lsda is None and dst == read(node, frames[START]["fde"], len(dst), ".eh_frame") and
            src[12:].rstrip(b"\0") == dst[12:].rstrip(b"\0") and abs(len(src)-len(dst)) in (0, 4), "saved CFI")
    placed = bytearray(b)
    for j, (r, (i, a, add)) in enumerate(zip(mask, SITES[START], strict=True)):
        require((r["offset"], r["kind"], r["width"], r["addend"], r["target_base"]) ==
                (i, 9 if a in GOT else 2, 4, add, a) and b[i:i+4] == bytes(4) and
                base(t, START, i, add) == a and r["target_destination"] == GOT.get(a, a+add+4), "site")
        struct.pack_into("<i", placed, i, a+add-START-i)
        require(not bp.compare(b, t, mask[:j]+mask[j+1:])["relocation_qualified"], "missing RELA")
        altered = flip(t, i)
        require(bp.compare(b, altered, mask)["relocation_qualified"] and
                base(altered, START, i, add) != a, "incorrect link target")
    require(placed == t, "exact placement")
    for i in (0, 13, 99, 120, 125, 145, 149, 154, 200):
        require(not bp.compare(b, flip(t, i), mask)["relocation_qualified"], "fixed-bit change")
    for va, literal in LITERALS.items():
        data = read(node, va, len(literal), ".rodata")
        require(data == literal and flip(data, len(data)-1) != literal, "string content")
    for va in (ALLOC, ERROR, OOM, OVERFLOW):
        h = report["helpers"][hex(va)]
        require(h["frame"] == frames[va] and h["target_body_sha256"] ==
                digest(read(node, va, frames[va]["end"]-va, ".text")), "helper target")
    print("node #115", SHA)
    print("reserve 0x45294a0..0x45295a4 raw", cmp["raw_equal_bytes"],
          "fixed 224/224 placed 260/260, nine omitted and nine redirected fields rejected")
    print("three caller edges via 0x64e7c50, three 112-byte failure copies, two owned messages")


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
    require((f["end"], f["fde"], f["cie"], f["lsda"]) == (END, 0xeccd50, 0xca6ed8, None), "gate FDE")
    slots = relative(node)
    require(all(slots[a] == v and v in frames for a, v in GOT.items()), "node RELATIVE")
    calls = inspect_callers(node, frames)
    if args.build:
        report, b = check_sources(node, frames, calls, args.build.resolve())
    else:
        require(not args.write, "writing requires the build")
        report = json.loads((HERE / "census.json").read_bytes())
        b = (HERE / "bodies.bin").read_bytes()
    replay(node, frames, calls, report, b)
    data = (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()
    if args.write:
        args.write.mkdir(parents=True, exist_ok=True)
        (args.write / "census.json").write_bytes(data)
        (args.write / "bodies.bin").write_bytes(b)
    else:
        require(data == (HERE / "census.json").read_bytes() and b == (HERE / "bodies.bin").read_bytes(),
                "changed report or body")
    print("census", digest(data), "object", digest(b))


if __name__ == "__main__":
    main()
