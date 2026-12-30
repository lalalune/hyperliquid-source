"""RE-010 #3919. Outcome registration token constructor, static #115 probe."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from importlib.util import module_from_spec, spec_from_file_location

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("vote", HERE.parent / "RE-010-i3919-exchange-vote-fold/census.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require

WINDOW_PREFIX = "node115-i3919-outcome-token-"
START = 0x2c5cce0
FORMAT, MAX = 0x43d137, 0x4551a0
DATA = {FORMAT: b"\x01o\xc0\x00", MAX: b"1844674407370955"}
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
ALLOC = (9, "_rjem_malloc", 0x64df480)
FAIL = (9, "raw_vec12handle_error", 0x64df498)
FIELDS = [
    (78, 9, "7Display3fmt", 0x64df6c8), (93, 2, ".Lanon.", FORMAT),
    (121, 9, "format12format_inner", 0x64df6e8), (177, 4, "4exch8allocate", 0x2c54de0),
    (446, 4, "12insert_entry", 0x26db6f0), (457, *ALLOC), (476, 2, ".LCPI", MAX),
    (519, *ALLOC), (681, 4, "4exch3set", 0x2c55a20), (706, *FREE),
    (746, 4, "4exch6finish", 0x2c52480), (850, *FREE), (933, *FREE),
    (969, *FAIL), (985, *FAIL), (1006, *FREE), (1027, *FREE), (1035, 4, "_Unwind_Resume", 0x63f0a50),
]


def build(directory, probe):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe / "Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", directory, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    results, inserts = [], []
    for path in sorted((directory / "release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx, int) or not sym["st_size"]:
                    continue
                sec = elf.get_section(idx)
                if "12insert_entry" in sym.name and sym["st_info"]["type"] == "STT_FUNC":
                    require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "insert extent")
                    fields = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                               table.get_symbol(r["r_info_sym"]).name)
                              for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations()]
                    inserts.append((sym.name, sec.data(), fields))
                if sym.name != "create":
                    continue
                require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == sec.data_size
                        and sym["st_value"] == 0, "whole function")
                ops, data = [], {}
                for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    kind = r["r_info_type"]
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    ops.append((r["r_offset"], kind, r["r_addend"], name))
                    if kind == 2:
                        pos = ref["st_value"]
                        length = 4 if r["r_offset"] == 93 else 16
                        data[name] = elf.get_section(ref["st_shndx"]).data()[pos:pos+length]
                lsda = elf.get_section_by_name(".gcc_except_table." + sym.name)
                refs = {table.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
                        for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                        if r["r_info_type"] == 2 and not r["r_addend"]}
                at = refs[idx] - 8
                require(refs[elf.get_section_index(lsda.name)] == at + 17, "LSDA PC32")
                eh = elf.get_section_by_name(".eh_frame").data()
                fde = c.frame(eh, at, sec.data_size)
                pos = at + 4 - struct.unpack_from("<I", fde, 4)[0]
                cie = eh[pos:pos+32]
                slot = "DW.ref.rust_eh_personality"
                require(refs[elf.get_section_index(".data." + slot)] == pos + 19, "CIE PC32")
                entry, = elf.get_section_by_name(".rela.data." + slot).iter_relocations()
                require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0)
                        and table.get_symbol(entry["r_info_sym"]).name == "rust_eh_personality", "personality")
                results.append((sec.data(), ops, data, cie, fde, lsda.data()))
    result, = results
    insert, = inserts
    return (*result, insert)


def insertion(im, insert, symbol):
    name, body, fields = insert
    require(name == symbol, "entry specialization")
    start, end = im.exact_fde(0x26db6f0)
    dests = [0x1c9a1d0, 0x64df480, 0x64df490, 0x4585c0, 0x641fab8, 0x64df730]
    require([(o, k) for o, k, _, _ in fields] ==
            [(65, 4), (99, 9), (207, 9), (214, 2), (221, 2), (232, 9)], "entry fields")
    linked = bytearray(body)
    for (off, _, add, _), dest in zip(fields, dests, strict=True):
        require(add == -4 and not any(linked[off:off+4]), "entry operand")
        struct.pack_into("<i", linked, off, dest+add-start-off)
    p = im.offset(start)
    require(linked == im.blob[p:p+end-start], "entry comparison")
    print("unclaimed control", hex(start), "placed", len(body))
    return dict(start=start, end=end, symbol=name, source_hex=body.hex(), operands=fields,
                destinations=dests, target_hex=linked.hex())


def frames(im, start, row, cie, fde, lsda):
    c.START = start
    target = c.frame(im.blob, im.offset(row["fde"]), row["end"]-start)
    p = im.offset(row["lsda"])
    table = c.decode(lsda)
    require(im.blob[p:p+len(bytes.fromhex(table[0]))].hex() == table[0], "LSDA")
    a, b = c.place_unwind(cie, fde, row, 0x64efa28)
    p = im.offset(row["cie"])
    require(im.blob[p:p+len(a)] == a, "CIE")
    print(hex(start), "CIE", len(a), "FDE", len(b), "vs", len(target), "LSDA", table)
    require(len(b)-len(target) in (0, 4) and b[4:] == target[4:] + bytes(len(b)-len(target)), "FDE")
    for field in ("fde", "lsda", "cie"):
        change = {**row, field: row[field]+4}
        require(c.place_unwind(cie, fde, change, 0x64efa28)[1][4:len(target)] != target[4:], "accepted shift")
    return dict(addresses=row, source=fde.hex(), placed=b.hex(), target=target.hex(),
                cie=cie.hex(), placed_cie=a.hex(), table=table)


def check(im, body, ops, data, rows):
    start = START
    _, end = im.exact_fde(start)
    pos = im.offset(start)
    target = im.blob[pos:pos+end-start]
    require(len(body) == len(target) and len(ops) == len(FIELDS), "extent")
    masks = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in ops]

    def valid(blob, relocs, literals):
        placed = bytearray(body)
        for (off, kind, add, sym), (at, typ, role, dest) in zip(relocs, FIELDS, strict=True):
            if (off, kind, add) != (at, typ, -4) or role not in sym:
                return False
            if dest in DATA and literals.get(sym) != DATA[dest]:
                return False
            if body[off:off+4] != bytes(4):
                return False
            struct.pack_into("<i", placed, off, dest + add - start - off)
        return placed == blob

    require(valid(target, ops, data), "operand placement " + hex(start))
    require(not valid(target[:-1], ops, data) and not valid(target+b"x", ops, data), "extent mutation")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops, data), "byte mutation")
    for i, (o, k, a, sym) in enumerate(ops):
        for wrong in [(o, k, a, "wrong"), (o, k, a+1, sym)]:
            require(not valid(target, ops[:i]+[wrong]+ops[i+1:], data), "operand mutation")
    for symbol in data:
        require(not valid(target, ops, {**data, symbol: b"?"}), "data mutation")
    metrics = c.compare(body, target, masks)
    outside = [i for i in range(len(body)) if all(not o <= i < o+4 for o, *_ in ops)]
    copies = []
    for row in rows:
        if row["end"] - row["start"] == len(body):
            p = im.offset(row["start"])
            if all(im.blob[p+i] == body[i] for i in outside):
                copies.append(row["start"])
    print(hex(start), len(body), "raw", metrics["raw_equal_bytes"], "outside",
          metrics["equal_non_relocation_bytes"], "placed", len(body), "copies", len(copies))
    require(start in copies, "missing self")
    return dict(start=start, end=end, symbol="create", source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=metrics,
                relocations=masks, operands=ops, destinations=FIELDS, copies=copies,
                rejected=dict(bytes=len(body), extents=2, symbols=len(ops), addends=len(ops)))


def callers(im):
    base, text = im.text_bytes()
    edges = {START: [0x2c5db01, 0x2c5db11], 0x2c5d4b0: [0x27069a1, 0x2c6035c, 0x2c60d74, 0x2c61424]}
    hits = {k: [] for k in edges}
    for opcode in (b"\xe8", b"\xe9"):
        i = text.find(opcode)
        while 0 <= i <= len(text)-5:
            dest = base + i + 5 + struct.unpack_from("<i", text, i+1)[0]
            if dest in edges:
                require(opcode == b"\xe8", "unexpected jump")
                hits[dest].append(base+i)
            i = text.find(opcode, i+1)
    require(hits == edges, "unexpected direct references " + str(hits))
    chain = []
    for dest, sites in edges.items():
        for site in sites:
            parent = im.fde(site)
            owners = {0x2c5db01: 0x2c5d4b0, 0x2c5db11: 0x2c5d4b0, 0x27069a1: 0x2706850,
                      0x2c6035c: 0x2c5fa80, 0x2c60d74: 0x2c607e0, 0x2c61424: 0x2c60f60}
            require(parent == im.exact_fde(owners[site]) and site+5 <= parent[1], "caller FDE")
            p = im.offset(site)
            chain.append(dict(caller=parent, site=site, callee=im.exact_fde(dest),
                              context=im.blob[p-28:p+24].hex()))
    print("calls", [(hex(r["caller"][0]), hex(r["site"]), hex(r["callee"][0])) for r in chain])
    return chain


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    chain = callers(im)
    slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
             0x64df6c8: 0x1689420, 0x64df6e8: 0x141e3a0, 0x64efa28: 0x5cad7b0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "GOT slots")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = build(d/"a", HERE/"probe")
        require(result == build(d/"b", HERE/"probe"), "two builds")
        body, ops, data, cie, fde, lsda, insert = result
        control = insertion(im, insert, ops[4][3])
        for addr, raw in DATA.items():
            p = im.offset(addr)
            require(im.blob[p:p+len(raw)] == raw, "target literal")
        print("two clean builds agree")
        rows = c.eh_frame_records(im.blob)[1]
        record = check(im, body, ops, data, rows)
        row, = [r for r in rows if r["start"] == START]
        record["frames"] = frames(im, START, row, cie, fde, lsda)
        record["source_offset"] = 0
        print("copies", [hex(a) for a in record["copies"]])
        require(record["copies"] == [START], "unexpected duplicate")
        alt = d/"probe"
        shutil.copytree(HERE/"probe", alt)
        shared = alt/"base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent)+"/"), encoding="utf-8")
        src = alt/"exch/src/lib.rs"
        src.write_text(src.read_text(encoding="utf-8").replace("0x32;", "0x33;").replace("100000,", "100001,")
                       .replace('"o{}"', '"p{}"'), encoding="utf-8")
        bad, bad_ops, literals, *_ = build(d/"bad", alt)
    require(len(bad) == len(body) and [r[:3] for r in bad_ops] == [r[:3] for r in ops], "bad layout")
    changes = [(i, a, b) for i, (a, b) in enumerate(zip(body, bad)) if a != b]
    print("prefix and quantity controls", changes, literals[bad_ops[1][3]])
    require(changes == [(163, 160, 161), (590, 50, 51)] and literals[bad_ops[1][3]] == b"\x01p\xc0\x00",
            "prefix and amount")
    doc = dict(target_sha256=c.TARGET, records=[record], slots=slots, xrefs=chain, insertion=control,
               callees=[im.exact_fde(a) for a in (0x2c54de0, 0x2c55a20, 0x2c52480)],
               data={k:v.hex() for k,v in data.items()},
               negative=dict(source_hex=bad.hex(), operands=bad_ops, differences=changes,
                             data={k:v.hex() for k,v in literals.items()}))
    for name, raw in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.save:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, "archive " + name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), component="exchange",
            target="node115", start=start, end=row["end"],
            label="Outcome token allocation, set insertion and quantity setup",
            source=dict(path=path, encoding="binary", offset=row["source_offset"], length=row["end"]-start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 independent outcome token probe",
            boundary_basis="Complete #115 FDE and STT_FUNC, two calls in 0x2c5d4b0",
            target_body_sha256=row["target_body_sha256"], evidence=evidence,
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
