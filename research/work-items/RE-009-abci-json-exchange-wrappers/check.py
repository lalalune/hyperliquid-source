"""RE-009 #3923. Compare snapshot wrappers and check both native layout families."""
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from capstone.x86_const import X86_REG_RIP

HERE = Path(__file__).resolve().parent
ITEMS = Path.cwd() / "research/work-items"
sys.path.insert(0, str(ITEMS / "RE-009-node115-abci-state-writer-copies"))
from record import ROOT, Target, functions, operands, compare, mutations, require, sha

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MANIFEST = ITEMS / "RE-001-node115-foundation-small-map-json-wave3/Cargo.toml"
TRIPLE = "x86_64-unknown-linux-gnu"
OUT = ROOT / "work/json-exchange"
WRITERS = [(0x50deb30, 0x5481900, 0x5481690, 0x55fc350, 0x55e98c0),
           (0x50dd9d0, 0x5480950, 0x5482640, 0x55fcdf0, 0x55e9430)]


def unwind(objects, symbol):
    for path in objects:
        obj = ELFFile(BytesIO(path.read_bytes()))
        section = obj.get_section_by_name(".rela.eh_frame")
        if section is None:
            continue
        symbols = obj.get_section_by_name(".symtab")
        for r in section.iter_relocations():
            index = symbols.get_symbol(r["r_info_sym"])["st_shndx"]
            if type(index) != int or obj.get_section(index).name != ".text." + symbol:
                continue
            require(r["r_info_type"] == 2 and r["r_addend"] == 0, "initial PC")
            raw = obj.get_section_by_name(".eh_frame").data()
            pos = r["r_offset"] - 8
            cie = pos + 4 - struct.unpack_from("<I", raw, pos + 4)[0]
            size = 4 + struct.unpack_from("<I", raw, pos)[0]
            return raw[cie:cie+24], raw[pos:pos+size]
    raise ValueError("missing unwind record " + symbol)


def build():
    def run(args):
        print("+", *[str(s).replace(str(ROOT) + "/", "") for s in args], flush=True)
        subprocess.run(args, check=True, cwd=ROOT)

    run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
         "--target", TRIPLE, "--target-dir", OUT, "--manifest-path", MANIFEST,
         "-p", "serde_json", "-p", "serde"])
    deps = OUT / TRIPLE / "release/deps"
    args = ["rustc", "+1.95.0", "--target", TRIPLE, "--crate-type=bin", "--edition=2021",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "--emit=obj",
            "-Ldependency=" + str(deps.relative_to(ROOT))]
    for name in ("serde", "serde_json"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib.relative_to(ROOT)}"])
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        run([*args, HERE / "json.rs", "--out-dir", tmp])
        objs = sorted(Path(tmp).glob("json.json.*.rcgu.o"))
        result = {}
        for token in ("8snapshot17h", "4json3key17h", "4json3aux17h", "27format_escaped_str_contents17h"):
            func, = functions(objs, token)
            result[token] = (*func, *unwind(objs, func[0]))
        return result


def instructions(t, addr):
    return t.disassemble(addr, t.body(addr))


def external(t, addr):
    return operands(instructions(t, addr), addr, addr + len(t.body(addr)))


def layout_shifts(t, a, b, count):
    high, low = instructions(t, a), instructions(t, b)
    shifts = []
    for i, j in zip(high, low, strict=True):
        off = i.address - a
        require(off == j.address - b and i.mnemonic == j.mnemonic, "unaligned operations")
        if i.disp == j.disp or "rip" in i.op_str:
            continue
        require(i.disp - j.disp == 0xb70 and i.disp_offset == j.disp_offset, "wrong layout")
        require(i.disp_size == j.disp_size == 4 and i.disp_offset > 0, "disp32")
        p = i.disp_offset
        require(i.bytes[:p] == j.bytes[:p] and i.bytes[p+4:] == j.bytes[p+4:], "non-displacement")
        shifts.append([hex(off), hex(i.disp), hex(j.disp)])
    require(len(shifts) == count, "shift count")
    return shifts


def witness(t):
    links = []
    for parent, rmp, wrapper, child, locus in WRITERS:
        p = external(t, parent)
        require(p[0x143][1] == rmp and p[0x1c9][1] == wrapper, "parent linkage")
        refs = external(t, child)
        require(refs[0xa4][1] == locus, "locus")
        keys = []
        for i in instructions(t, child):
            if i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP:
                addr = i.address + i.size + i.disp
                keys.append(addr)
                if len(keys) == 3:
                    break
        for addr, text in zip(keys, (b"locus", b"perp_dexs", b"spot_books"), strict=True):
            require(t.read(addr, len(text)) == text, "nested key")
        links.append(dict(parent=hex(parent), rmp=hex(rmp), wrapper=hex(wrapper),
                          child=hex(child), locus=hex(locus), keys=list(map(hex, keys))))
    a, b = external(t, 0x55fc350), external(t, 0x55fcdf0)
    require(len(a) == 106 and a.keys() == b.keys() and
            [k for k in a if a[k][1] != b[k][1]] == [0xa4], "nested destinations")
    exchange = layout_shifts(t, 0x55fc350, 0x55fcdf0, 57)
    locus = layout_shifts(t, 0x55e98c0, 0x55e9430, 13)
    rmp = layout_shifts(t, 0x5481900, 0x5480950, 73)

    def offsets(rows):
        return {(int(high, 16), int(low, 16)) for _, high, low in rows}

    common = offsets(exchange + locus)
    extra = offsets(rmp) - common
    require(len(common) == 70 and common <= offsets(rmp) and
            extra == {(0x1c60, 0x10f0), (0x1c70, 0x1100), (0x4358, 0x37e8)}, "codec pairs")
    require(all((h-8, l-8) in common for h, l in extra), "second words")

    # aux is an immediate adjustment rather than a shifted disp32 field.
    aux = []
    for start, delta, field, entry in [(0x55e98c0, 0x7c0, 0x5672940, 0x509aae0),
                                       (0x55e9430, 0xb9b, 0x5670ba0, 0x5084ac0)]:
        site, = [i for i in instructions(t, start) if i.address == start+0x35d]
        require(site.mnemonic == "add" and site.op_str == f"rbx, {delta:#x}" and
                external(t, start)[0x36b][1] == field, "aux address")
        key, tail, _ = external(t, field).values()
        require(t.read(key[1], 3) == b"aux" and tail[1] == entry, "aux key")
        require(external(t, entry)[8][1] == 0x510d230, "aux writer")
        store, = [i for i in instructions(t, entry) if i.address == entry+0x51]
        require(store.mnemonic == "mov" and bytes(store.bytes[-4:]) == b"null", "aux value")
        aux.append(dict(field=hex(field), entry=hex(entry), delta=hex(delta), store=store.op_str))
    return dict(links=links, json_disp32=exchange, locus_disp32=locus, rmp_disp32=rmp, aux=aux)


def verify(t, built):
    elf = ELFFile(BytesIO(t.data))
    dyn = elf.get_section_by_name(".dynsym")
    rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == 0x64df508]
    require(rel["r_info_type"] == 6 and dyn.get_symbol(rel["r_info_sym"]).name == "memcpy", "import")
    for addr, line, col in [(0x64a1eb8, 664, 42), (0x64ab600, 2022, 9), (0x64ab5d0, 2032, 9)]:
        length, l, c = struct.unpack("<QII", t.read(addr+8, 16))
        require(t.read(t.relative[addr], length).endswith(b"/serde_json/src/ser.rs")
                and (l, c) == (line, col), "panic location")
    require(t.read(0x458fc8, 8) == b"exchange", "key")
    require(t.read(0x91c251, 40) == b"internal error: entered unreachable code", "panic")
    blob = bytearray()
    records = []
    for token, sites in [("8snapshot17h", (0x5481690, 0x5482640)),
                         ("4json3key17h", (0x510d230,)),
                         ("4json3aux17h", (0x509aae0,)),
                         ("27format_escaped_str_contents17h", (0x50a3510,))]:
        symbol, code, fields, cie, fde = built[token]
        offset = len(blob)
        blob.extend(code)
        for a in sites:
            native = t.body(a)
            target_fde = t.read(t.fdes[a]["fde"], len(fde))
            require(cie == t.read(t.fdes[a]["cie"], 24) and cie[:4] == struct.pack("<I", 20), "CIE")
            require(fde[:4] == target_fde[:4] == struct.pack("<I", len(fde)-4) and
                    fde[12:] == target_fde[12:] and t.fdes[a]["lsda"] is None, "CFI")
            rows = [r for r, _ in fields]
            cmp = compare(code, native, rows)
            require(cmp["relocation_qualified"], hex(a))
            mutations(t, a, code, native, rows)
            refs = external(t, a)
            require(sorted(refs) == [r["offset"] for r in rows], "missing relocation")
            dest = [refs[r["offset"]][1] for r in rows]
            if token == "8snapshot17h":
                child, = [w[3] for w in WRITERS if w[2] == a]
                expected = [0x458fc8, 0x510d230, child, 0x64df508, 0x5963a10, 0x5963a10,
                            0x91c251, 0x64a1eb8, 0x64df730, 0x5963a10, 0x5963a10, 0x5963a10,
                            0x64ab600, 0x64df520, 0x64ab5d0, 0x64df848]
                require(dest == expected and "Payload" in fields[2][1], "wrapper destinations")
                # A callee swap passes the mask but violates the paired layout.
                other = WRITERS[1 if a == WRITERS[0][2] else 0][3]
                altered = bytearray(native)
                struct.pack_into("<i", altered, 0xa7, other - a - 0xab)
                wrong = operands(t.disassemble(a, altered), a, a+len(code))[0xa7][1]
                require(compare(code, altered, rows)["relocation_qualified"] and wrong == other
                        and wrong != child, "twin switch")
            if a == 0x510d230:
                require(dest == [0x64df508, 0x5963a10, 0x50a3510, 0x91c251, 0x64a1ea0,
                                 0x64df730] + [0x5963a10]*4, "key destinations")
            print(hex(a), len(code), "raw", cmp["raw_equal_bytes"], "qualified",
                  cmp["equal_non_relocation_bytes"], "relocations", len(rows))
            records.append(dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=symbol,
                                cie_hex=cie.hex(), source_fde=fde.hex(), native_fde=target_fde.hex(),
                                target_body_sha256=sha(native), source_body_sha256=sha(code),
                                source_offset=offset, relocations=rows, comparison=cmp,
                                symbols=[name for _, name in fields], destinations=list(map(hex, dest))))
    # The second aux entry is shorter. Do not align, mask or register it.
    other = t.body(0x5084ac0)
    candidate = built["4json3aux17h"][1]
    require((len(other), len(candidate)) == (193, 196), "extent control")
    mismatch = dict(start=0x5084ac0, end=0x5084ac0+len(other), target_sha256=sha(other),
                    source_sha256=sha(candidate), source_size=len(candidate),
                    length_update=[i.op_str for i in instructions(t, 0x5084ac0)
                                   if i.address == 0x5084ac0+0x58])
    print("0x5084ac0 unmatched 193 vs 196, no aligned comparison")
    return bytes(blob), dict(target_sha256=SHA, records=records, layout=witness(t),
                             unmatched=mismatch)


if __name__ == "__main__":
    target = Target()
    require(sha(target.data) == SHA, "node #115 required")
    print("RE-009 #3923", SHA, flush=True)
    first = build()
    require(first == build(), "nonreproducible symbols, bodies or relocations")
    blob, doc = verify(target, first)
    print("two builds, opcode and operand mutations, nested writer swaps and 70/73 common offsets and both aux null stores passed")
    for name, raw in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(raw)
        require(raw == (HERE / name).read_bytes(), name)
        print(name, sha(raw))
