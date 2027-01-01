"""RE-012 #3921. Compare four error destructors and their switch tables statically."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
READER = HERE.parent / "RE-012-info-query-cleanup-115/census.py"
TAGS = HERE.parent / "RE-005-node115-error-drop-glue/candidate/src/tags.rs"
Q = runpy.run_path(str(READER))
Image, sha, require, compare = (Q[k] for k in ("Image", "sha", "require", "compare"))
WINDOW_PREFIX = "node115-info-error-cleanup-"
ERROR, INNER, IO, NESTED = 0x29EC3C0, 0x29EF330, 0x29ECA70, 0x29F1C10
ROLES = {
    ERROR: ("node115_error_drop..Error", 488),
    INNER: ("node115_error_drop..Inner", 388),
    IO: ("std..io..error..Error", 209),
    NESTED: ("node115_error_drop..tm..T", 226),
}
TABLES = {ERROR: (0x600B50, [156, 26, 7]), INNER: (0x600F64, [36])}
CALLERS = {
    ERROR: [0x29E2370, 0x29E6B50, 0x29E9EC0, 0x29E6120, 0x29E9310, 0x29EB7B0,
            0x29E5FB0, 0x29E91E0, 0x29EB6C0, 0x29E3570, 0x29E7130, 0x29EA370,
            0x29E3600, 0x29E71C0, 0x29EA400],
    INNER: [ERROR], IO: [ERROR], NESTED: [INNER],
}


def relocations(elf, section):
    rel = elf.get_section_by_name(".rela" + section.name)
    for r in rel.iter_relocations():
        sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        require(sym["st_value"] == 0, "nonzero symbol value")
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=r["r_offset"], addend=r["r_addend"], kind=r["r_info_type"],
                   width=4, symbol=name)


def objects(build):
    found = {}
    for path in (build / "release/deps").glob("node115_error_drop-*.node115_error_drop.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            for va, (role, size) in ROLES.items():
                if "drop_in_place$LT$" + role + "$GT$" not in sym.name:
                    continue
                require(va not in found and sym["st_info"]["type"] == "STT_FUNC",
                        "use a clean build with one definition per role")
                sec = elf.get_section(sym["st_shndx"])
                require(sec.name == ".text." + sym.name and sym["st_value"] == 0 and
                        sym["st_size"] == sec["sh_size"] == size, "incomplete symbol extent")
                found[va] = elf, sym.name, sec
    require(found.keys() == ROLES.keys(), "missing role")
    return found


def apply(raw, address, fields, bases):
    out = bytearray(raw)
    for field, base in zip(fields, bases, strict=True):
        off = field["offset"]
        require(out[off:off+4] == bytes(4), "expected distinct empty RELA fields")
        struct.pack_into("<i", out, off, base + field["addend"] - address - off)
    return bytes(out)


def verify_section(node, section, address, name, fields, bases):
    raw = section.data()
    expected = node.read(address, len(raw), name)
    actual = apply(raw, address, fields, bases)
    require(actual == expected, f"failed placement at {address:#x}")
    require(actual != node.read(address+1, len(raw), name), "shift accepted")
    for index in range(len(fields)):
        wrong = bases.copy()
        wrong[index] += 1
        require(apply(raw, address, fields, wrong) != expected, "wrong reference accepted")
    for index in range(len(raw)):
        changed = bytearray(actual)
        changed[index] ^= 1
        require(changed != expected, "bit change accepted")
    return actual


def jump_tables(node, va, elf, symbol, fields):
    addr, counts = TABLES[va]
    sec = elf.get_section_by_name(".rodata." + symbol)
    entries = list(relocations(elf, sec))
    require(sec["sh_size"] == 4 * len(entries) == 4 * sum(counts), "table extent")
    for i, f in enumerate(entries):
        require(f["offset"] == 4*i and f["kind"] == 2 and f["symbol"] == ".text." + symbol,
                "table reference")
    placed = verify_section(node, sec, addr, ".rodata", entries, [va] * len(entries))
    starts = {ins.address for ins in node.instructions(va)}
    anchors = [sum(counts[:i]) * 4 for i in range(len(counts))]
    require([r["addend"]+4 for r in fields if r["kind"] == 2] == anchors, "table bases")
    for off, count in zip(anchors, counts):
        for disp in struct.unpack_from(f"<{count}i", placed, off):
            require(addr + off + disp in starts, "table target outside decoded instructions")
    return dict(base=hex(addr), counts=counts, addends=[e["addend"] for e in entries],
                placed_hex=placed.hex(), raw_sha256=sha(sec.data()))


def external_edges(node):
    elf = ELFFile(io.BytesIO(node.data))
    rela = elf.get_section_by_name(".rela.dyn").data()
    slot, = [(info, addend) for va, info, addend in struct.iter_unpack("<QQq", rela)
             if va == 0x64DF4A0]
    require(slot == (8, 0x635DE30), "allocator relative relocation")
    node.read(slot[1], 1, ".text")
    stub = node.read(0x63F0A50, 6, ".plt")
    ptr = 0x63F0A56 + struct.unpack_from("<i", stub, 2)[0]
    require(stub[:2] == b"\xff\x25" and ptr == 0x64EE178, "resume PLT")
    plt = elf.get_section_by_name(".rela.plt")
    entry, = [r for r in plt.iter_relocations() if r["r_offset"] == ptr]
    symbol = elf.get_section(plt["sh_link"]).get_symbol(entry["r_info_sym"])
    require(entry["r_info_type"] == 7 and entry["r_addend"] == 0 and
            symbol.name == "_Unwind_Resume", "resume jump slot")
    return dict(allocator_relative=hex(slot[1]), resume_plt_hex=stub.hex(),
                resume_slot=hex(ptr), resume_symbol=symbol.name)


def census(build):
    node = Image(Q["NODE"])
    model = Image(build / "release/node115_error_drop")
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    linked = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = objects(build)
    refs = {".text." + obj[1]: (4, va) for va, obj in objs.items()}
    refs.update(_rjem_sdallocx=(9, 0x64DF4A0), _Unwind_Resume=(4, 0x63F0A50))
    records, helpers, blob = [], [], bytearray()
    for va, (role, size) in ROLES.items():
        elf, symbol, sec = objs[va]
        src = linked[symbol]
        require(len(node.code(va)) == size == len(model.code(src)), "FDE size")
        node.instructions(va)
        edges = {}
        for caller in CALLERS[va]:
            sites = [hex(ins.address) for ins in node.instructions(caller)
                     if ins.mnemonic in ("jmp", "call") and
                     ins.operands[0].type == Q["capstone"].CS_OP_IMM and Q["direct"](ins) == va]
            require(len(sites) == {IO: 3, NESTED: 2}.get(va, 1), "caller multiplicity")
            edges[hex(caller)] = sites
        fields = list(relocations(elf, sec))
        refs_here = refs.copy()
        if va in TABLES:
            refs_here[".rodata." + symbol] = (2, TABLES[va][0])
        bases = []
        for f in fields:
            kind, base = refs_here[f["symbol"]]
            require(f["kind"] == kind and (kind == 2 or f["addend"] == -4), "reference form")
            bases.append(base)
        placed = verify_section(node, sec, va, ".text", fields, bases)
        cfi, other = node.cfi(va), model.cfi(src)
        require(cfi.rstrip(b"\0") == other.rstrip(b"\0"), "CFI mismatch")
        sites, table = node.sites(va)
        require((sites, table) == model.sites(src), "LSDA mismatch")
        row = dict(frame=node.frame(va), symbol=symbol, xrefs=edges, compiler_hex=sec.data().hex(),
                   target_sha256=sha(node.code(va)), linked_sha256=sha(placed), fields=fields,
                   bases=[hex(t) for t in bases], unplaced=compare(sec.data(), node.code(va), fields),
                   cfi_hex=cfi.hex(), compiler_cfi=other.hex(), sites=sites, table_hex=table)
        if va in TABLES:
            row["switch"] = jump_tables(node, va, elf, symbol, fields)
            row.update(label="info result shared error cleanup " + role, offset=len(blob))
            records.append(row)
            blob.extend(placed)
        else:
            helpers.append(row)
    doc = dict(target_sha256=Q["SHA"], records=records, unregistered_helpers=helpers,
               external=external_edges(node), tags_sha256=sha(TAGS.read_bytes()), reader_sha256=sha(READER.read_bytes()),
               sources={s: sha((HERE/s).read_bytes()) for s in ("Cargo.lock", "Cargo.toml", "src/main.rs")})
    return json.dumps(doc, indent=2, sort_keys=True) + "\n", bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(Q["ROOT"]).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for r in records:
        f = r["frame"]
        windows.append(dict(id=WINDOW_PREFIX + format(f["start"], "x"), component="info-api",
                            label=r["label"], target="node115", start=f["start"], end=f["end"],
                            target_body_sha256=r["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE, decoded cleanup calls, rustc 1.95.0 symbol and CFI",
                            source=dict(path=source, encoding="binary", offset=r["offset"],
                                        body_sha256=r["linked_sha256"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    report, bodies = census(args.build)
    for name, content in [("census.json", report.encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, "replay drift: " + name)
        print(name, sha(content))
    doc = json.loads(report)
    print("node115", Q["SHA"])
    for row in doc["records"] + doc["unregistered_helpers"]:
        print(hex(row["frame"]["start"]), row["unplaced"]["raw_equal_bytes"], "equal before placement,",
              row["unplaced"]["bytes"], "equal after,", len(row["fields"]), "fields")
    print("2 registered windows,", len(bodies), "bytes. IO and T excluded.")
    print("Placed table entries:", sum(len(r["switch"]["addends"]) for r in doc["records"]))
