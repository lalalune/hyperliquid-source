"""RE-001 #3906. Follow the two SmallMap Content readers through the value helper."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    "nested", HERE.parent / "RE-001-node115-l1map-nested-rows/census.py")
nested = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nested)
sha = nested.sha
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-content-unvalidated-pairs-"
TEXT, FIXED = 0x3b7cc20, 0x3b7ec30
ROOTS = {
    TEXT: (805, 80, "3Key", 0x3780520, 0x37805f0, 808),
    FIXED: (751, 60, "7Address", 0x378cc00, 0x378ccd2, 753),
}
nested.MATCHES = ROOTS
TUPLE, OTHER, EXPECT, LOC = 0x646f4f8, 0x646fa58, 0x6473b80, 0x6473fb8
LENGTH, DROP, VALUE, INVALID = 0x45a8f80, 0x3d63760, 0x469a930, 0x3b676e0
FREE, ADD, CLEAN, RESUME, CONTENT = 0x64df4a0, 0x64df520, 0x64df4c0, 0x63f0a50, 0x3b62630
EDGES = {
    TEXT: [TUPLE, LENGTH, DROP, 0x3a9c8b0, TUPLE, LENGTH, FREE, VALUE, DROP, TUPLE,
           INVALID, EXPECT, LENGTH, FREE, LOC, ADD, FREE, RESUME, FREE, DROP, CLEAN,
           CONTENT, RESUME, CLEAN],
    FIXED: [OTHER, LENGTH, DROP, 0x3a9d990, VALUE, DROP, OTHER, INVALID, EXPECT,
            LENGTH, LOC, ADD, CONTENT, CLEAN, DROP, RESUME, CLEAN],
    VALUE: [0x7db279, 0x3a9c250],
    0x3a9c250: [0x396ef80, FREE, 0x396ef80, FREE, RESUME],
}
SLOTS = {0x64df6c8: (0x1689420, "Display3fmt"), FREE: (0x635de30, "sdallocx"), ADD: (0x1681da0, "panic_const_add_overflow"),
         CLEAN: (0x1680cab, "panic_in_cleanup"), 0x64e0910: (0x5c54c30, "invalid_value"),
         0x64e0900: (0x5c54bd0, "invalid_type")}
VTABLES = {TUPLE: (0x38db600, "TupleVisitor"), OTHER: (0x38db600, "TupleVisitor"),
           EXPECT: (0x5c4ef80, "ExpectedInSeq"), 0x6472be8: (0x38db960, "PrimitiveVisitor")}
FOLLOW = {DROP, CONTENT, LENGTH, VALUE, INVALID, 0x3a9c8b0, 0x3a9d990, 0x3a9c250,
          0x396ef80, 0x398c560, 0x3a9ce00}
MISSES = {0x398c560: (307, 401), 0x3a9ce00: (332, 323)}


def objects(folder):
    units = {}
    for path in sorted(folder.glob("probe.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        assert obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL"
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                assert sym.name not in units
                sec = obj.get_section(sym["st_shndx"])
                assert not sym["st_value"] and sym["st_size"] == sec.data_size
                units[sym.name] = obj, sym, sec
    return units


def refs(obj, sec):
    table = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        yield r, table.get_symbol(r["r_info_sym"])


def place(start, src, fields, targets):
    out = bytearray(src)
    end = 0
    for field, dst in zip(fields, targets, strict=True):
        off = field["offset"]
        assert end <= off <= len(src)-4 and src[off:off+4] == bytes(4)
        disp = dst + field["addend"] - start - off
        if not -2**31 <= disp < 2**31:
            raise ValueError('relocation displacement out of i32 range')
        struct.pack_into("<i", out, off, disp)
        end = off+4
    return bytes(out)


def inspect(folder, read, frames, dynamic):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    units, plain = objects(folder/"root"), objects(folder/"plain")
    bare = objects(folder/"bare")
    data, seen = {}, {}

    def check_data(a, obj, sym):
        if a in data or a not in VTABLES.keys() | {LOC, 0x7db279, 0x7a4bec}:
            return
        if sym["st_shndx"] == "SHN_UNDEF":
            (obj, sym), = [(unit, s) for unit in {v[0] for v in units.values()}
                           for s in unit.get_section_by_name(".symtab").get_symbol_by_name(sym.name) or []
                           if s["st_shndx"] != "SHN_UNDEF"]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if a == 0x7db279:
            assert raw == read(a, 11) == b"Unvalidated"
            data[a] = raw.decode()
        elif a in VTABLES or a == LOC:
            (r, ref), = refs(obj, sec)
            assert r["r_info_type"] == 1
            if a == LOC:
                assert r["r_offset"] == 0 and raw[16:] == read(a+16, 8) == struct.pack("<II", 1575, 21)
                assert dynamic[a] == 0x443ca6
                assert read(dynamic[a], 61).endswith(b"/serde/src/private/de.rs")
                name = obj.get_section(ref["st_shndx"]).data()
                off = ref["st_value"] + r["r_addend"]
                assert name[off:off+int.from_bytes(raw[8:16], "little")].endswith(b"/src/private/de.rs")
                data[a] = dict(line=1575, column=21, path_equal=False)
            else:
                dst, role = VTABLES[a]
                assert role in ref.name and r["r_offset"] == 24 and not r["r_addend"]
                assert len(raw) == 32 and read(a, 24) == raw[:24] and dynamic[a+24] == dst
                data[a] = dict(raw=raw.hex(), method=ref.name, slot=dst)
        elif a == 0x7a4bec:
            assert raw == bytes(32)
            table = bytearray(raw)
            for i, (r, ref) in enumerate(refs(obj, sec)):
                assert r["r_offset"] == 4*i and r["r_info_type"] == 2
                assert obj.get_section(ref["st_shndx"]).name == ".text."+seen[0x396ef80]["symbol"]
                struct.pack_into("<i", table, i*4, 0x396ef80+r["r_addend"]-a-4*i)
            assert i == 7 and table == read(a, 32)
            data[a] = dict(placed=table.hex())

    def visit(a, name):
        if a in seen:
            assert seen[a]["symbol"] == name
            return
        obj, sym, sec = units[name]
        frame = frames[a]
        src, dst = sec.data(), read(a, frame["end"]-a)
        row = seen[a] = dict(start=a, end=frame["end"], frame=frame, symbol=name,
                             source_body_sha256=sha(src), target_body_sha256=sha(dst),
                             source_length=len(src), target=dst.hex())
        if a not in ROOTS:
            row["source"] = src.hex()
        if a in MISSES:
            assert (len(src), len(dst)) == MISSES[a]
            row["status"] = "extent-mismatch"
            return
        assert len(src) == len(dst)
        instructions = {i.address+i.size-4: i for i in md.disasm(src, 0)}
        fields, symbols, targets = [], [], []
        for r, ref in refs(obj, sec):
            off, kind = r["r_offset"], r["r_info_type"]
            assert kind in (2, 4, 9) and r["r_addend"] == -4
            ins = instructions[off]
            if kind == 4:
                assert ins.mnemonic in ("call", "jmp") and ins.imm_size == 4
            else:
                assert ins.disp_size == 4 and any(
                    op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                    for op in ins.operands)
            dest = nested.rel(dst, off, a)+4
            symbol = ref.name or obj.get_section(ref["st_shndx"]).name
            if kind == 9:
                expected, role = SLOTS[dest]
                assert dynamic[dest] == expected and role in symbol
            elif kind == 4:
                assert dest in frames or (dest == RESUME and symbol == "_Unwind_Resume")
            else:
                check_data(dest, obj, ref)
            fields.append(dict(offset=off, width=4, kind=kind, addend=-4))
            symbols.append(symbol)
            targets.append(dest)
        if a in EDGES:
            assert targets == EDGES[a]
        placed = place(a, src, fields, targets)
        assert placed == dst
        row.update(relocations=fields, symbols=symbols, destinations=targets,
                   raw_equal=sum(u == v for u, v in zip(src, dst)),
                   outside_fields=len(src)-4*len(fields), status="relocation-qualified")
        for addr, symbol in zip(targets, symbols):
            if addr in FOLLOW:
                visit(addr, symbol.removeprefix(".text."))

    rows, blob = [], b""
    for a, (size, _, key, caller, site, neg) in ROOTS.items():
        def select(build):
            name, = [s for s in build if "SeqDeserializer" in s and "next_element_seed" in s
                     and key in s and "Unvalidated" in s and "Flag" not in s]
            return name

        name = select(units)
        obj, sym, sec = units[name]
        assert "serde_json" in name and "IB3D_y" in name and sec.data_size == size
        visit(a, name)
        row = seen[a]
        row["unwind"] = nested.unwind(obj, sym, frames[a], read)
        call, = [i for i in md.disasm(read(caller, frames[caller]["end"]-caller), caller)
                 if i.address == site]
        assert call.mnemonic == "call" and call.bytes[0] == 232 and call.operands[0].imm == a
        control = select(plain)
        raw = plain[control][2].data()
        assert len(raw) == neg != size
        row.update(caller=frames[caller], site=site, call=call.bytes.hex(), source_offset=len(blob),
                   plain=dict(symbol=control, raw=raw.hex(), length=neg))
        src = sec.data()
        # Same reader body, different key specialization. Compare its actual callee.
        alt, = [s for s in bare if "next_element_seed" in s and "Unvalidatedy" in s
                and ("String" if a == TEXT else "7Address") in s]
        unit, _, other = bare[alt]
        assert other.data() == src
        (edge, child), = [(r, sym) for r, sym in refs(unit, other) if r["r_offset"] == 315]
        assert edge["r_info_type"] == 4 and edge["r_addend"] == -4
        alternate = bare[child.name][2].data()
        assert len(alternate) == (307 if a == TEXT else 332)
        assert len(alternate) != seen[EDGES[a][3]]["source_length"]
        row["bare_keys"] = dict(symbol=alt, callee=child.name, raw=alternate.hex(), length=len(alternate))
        placed = place(a, src, row["relocations"], EDGES[a])
        bad = bytearray(read(a, size))
        assert all(placed != t for t in (bad[:-1], bad+b"\0", read(a-1, size), read(a+1, size)))
        for i in range(size):
            bad[i] ^= 1
            assert bad != placed
            bad[i] ^= 1
        redirect = EDGES[a].copy()
        redirect[3] = EDGES[FIXED if a == TEXT else TEXT][3]
        assert place(a, src, row["relocations"], redirect) != bad
        blob += src
        rows.append(row)
    assert set(seen) == FOLLOW | ROOTS.keys()
    assert set(data) == VTABLES.keys() | {LOC, 0x7db279, 0x7a4bec}
    return blob, dict(target_sha256=SHA, records=rows, data=data, slots=SLOTS,
                      helpers=[seen[a] for a in sorted(FOLLOW)])


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        row = dict(id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
                   dependency='vendored-crates', label='serde SeqDeserializer::next_element_seed, Unvalidated ' + ('String' if a == TEXT else '20-byte') + ' key model and Unvalidated u64',
                   start=a, end=end, target_body_sha256=r['target_body_sha256'],
                   source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                               length=end-a, body_sha256=r['source_body_sha256']),
                   source_kind='serde 1.0.229 compiled with rustc 1.95.0',
                   boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 FUNC section. Caller, CFI and relocation checks in census.py.',
                   evidence=doc)
        row['relocations'] = dict(path=doc, pointer=['records', i, 'relocations'])
        windows.append(row)
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert len({d.resolve() for d in args.builds}) == 2
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    elf = ELFFile(io.BytesIO(image))
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    dynamic = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8 and not r["r_info_sym"]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    print("node #115", SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    assert read(RESUME, 6)[:2] == b"\xff\x25" and nested.rel(read(RESUME, 6), 2, RESUME)+4 == 0x64ee178
    stub, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
    assert elf.get_section_by_name(".dynsym").get_symbol(stub["r_info_sym"]).name == "_Unwind_Resume"
    blob, doc = inspect(args.builds[0], read, frames, dynamic)
    assert inspect(args.builds[1], read, frames, dynamic) == (blob, doc)
    for row in doc["records"]+doc["helpers"]:
        print(hex(row["start"]), row["status"], row["source_length"], row["end"]-row["start"],
              row.get("raw_equal"), row.get("outside_fields"), "plain", row.get("plain", {}).get("length"),
              "bare key reader", row.get("bare_keys", {}).get("length"))
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, sha(data))
    print("Two builds, caller, shifts, length, bit flips, key redirect and plain value checks passed")


if __name__ == "__main__":
    main()
