"""RE-010 #3919. Child registration through two alloc iterator specializations."""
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
WINDOW_PREFIX = "node115-i3919-child-register-"
COLLECT, FOLD, PROCESS, PAIR, DROP = 0x231b030, 0x2706850, 0x27857a0, 0x2774f50, 0x2825ea0
YES = 0x7c949e
# Compiler symbol fragments, including the monomorphized types.
NAMES = {
    COLLECT: "18from_iter_in_place",
    FOLD: "IntoIter$LT$T$C$A$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$8try_fold",
    PROCESS: "11try_process",
    PAIR: "drop_in_place$LT$exch..Pair$GT$",
    DROP: "IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
}
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
RESUME = (4, "_Unwind_Resume", 0x63f0a50)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
ERROR = (4, "exch..Error$u20$as$u20$core..ops..drop..Drop", 0x277e390)
ALLOC_ERR = (9, "raw_vec12handle_error", 0x64df498)
FIELDS = {
    COLLECT: [(86, 4, NAMES[FOLD], FOLD), (176, *FREE), (331, *FREE), (422, *FREE),
              (451, 4, NAMES[DROP], DROP), (459, *RESUME), (465, *PANIC)],
    FOLD: [(66, 9, "_rjem_malloc", 0x64df480), (196, 2, "anon.", YES), (207, 2, "anon.", YES),
           (338, 4, "exch8register", 0x2c5d4b0), (438, *ERROR), (591, *ALLOC_ERR), (609, *ALLOC_ERR),
           (707, *RESUME), (726, *FREE), (739, 4, NAMES[PAIR], PAIR), (747, *RESUME),
           (763, 4, NAMES[PAIR], PAIR), (771, *RESUME)],
    PROCESS: [(92, 4, NAMES[COLLECT], COLLECT), (228, *FREE), (262, *ERROR), (270, *RESUME), (276, *PANIC)],
    PAIR: [(20, *FREE), (42, *FREE)],
    DROP: [(57, *FREE), (145, *FREE)],
}


def build(directory, probe):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe / "Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", directory, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    funcs, data, unwind = {}, {}, {}
    for path in sorted((directory / "release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx, int) or not sym["st_size"]:
                    continue
                sec = elf.get_section(idx)
                if sym.name.startswith("anon.") and sym["st_size"] == 3:
                    pos = sym["st_value"]
                    data[sym.name] = sec.data()[pos:pos+3]
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                for start, pattern in NAMES.items():
                    if pattern in sym.name:
                        break
                else:
                    continue
                require(start not in funcs and sym["st_size"] == sec.data_size and sym["st_value"] == 0,
                        "unique body extent")
                ops = [(r["r_offset"], r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"]).name)
                       for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations()]
                funcs[start] = sym.name, sec.data(), ops
                if start not in (COLLECT, FOLD):
                    continue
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
                unwind[start] = cie, fde, lsda.data()
    require(funcs.keys() == NAMES.keys(), "missing function")
    return funcs, data, unwind


def frames(im, start, row, cie, fde, lsda):
    c.START = start
    target = c.frame(im.blob, im.offset(row["fde"]), row["end"]-start)
    p = im.offset(row["lsda"])
    if start == COLLECT:
        # LPStart omitted, indirect PC-relative type table, ULEB128 calls.
        require(lsda[:5].hex() == "ff9b190115" and lsda[26:32].hex() == "7f0000000000",
                "action -1 and empty filter list")
        _, calls = c.decode(bytes.fromhex("ffff01") + lsda[4:])
        table = lsda[:32].hex(), calls
    else:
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


def check(im, start, funcs, data, rows):
    name, body, ops = funcs[start]
    _, end = im.exact_fde(start)
    pos = im.offset(start)
    target = im.blob[pos:pos+end-start]
    require(len(body) == len(target) and len(ops) == len(FIELDS[start]), "extent")
    masks = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in ops]

    def valid(blob, relocs, literals):
        placed = bytearray(body)
        for (off, kind, add, sym), (at, typ, role, dest) in zip(relocs, FIELDS[start], strict=True):
            if (off, kind, add) != (at, typ, -2 if at == 196 else -4) or role not in sym:
                return False
            if dest in funcs and funcs[dest][0] != sym:
                return False
            if dest == YES and literals.get(sym) != im.blob[im.offset(YES):im.offset(YES)+3]:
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
    if start == FOLD:
        require(not valid(target, ops, {ops[1][3]: b"Yas"}), "data mutation")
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
    return dict(start=start, end=end, symbol=name, source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=metrics,
                relocations=masks, operands=ops, destinations=FIELDS[start], copies=copies,
                rejected=dict(bytes=len(body), extents=2, symbols=len(ops), addends=len(ops)))


def callers(im):
    base, text = im.text_bytes()
    edges = {PROCESS: [0x2c603f4], COLLECT: [0x27857fb], FOLD: [0x231b085]}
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
    for parent, site, dest in [(0x2c5fa80, 0x2c603f4, PROCESS), (PROCESS, 0x27857fb, COLLECT),
                               (COLLECT, 0x231b085, FOLD), (FOLD, 0x27069a1, 0x2c5d4b0),
                               (0x2c5fa80, 0x2c6035c, 0x2c5d4b0), (0x2c5fa80, 0x2c60471, 0x2c21ec0)]:
        p = im.offset(site)
        require(im.fde(site) == im.exact_fde(parent), "caller")
        require(im.blob[p] == 232 and site+5+struct.unpack_from("<i", im.blob, p+1)[0] == dest, "call")
        chain.append(dict(caller=im.fde(site), site=site, callee=im.exact_fde(dest),
                          context=im.blob[p-28:p+24].hex()))
    return chain


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    chain = callers(im)
    slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
             0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "GOT slots")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = build(d/"a", HERE/"probe")
        require(result == build(d/"b", HERE/"probe"), "two builds")
        funcs, data, unwind = result
        alt = d/"probe"
        shutil.copytree(HERE/"probe", alt)
        shared = alt/"base/src/lib.rs"
        shared.write_text(shared.read_text().replace("../../../../", str(HERE.parent)+"/"))
        src = alt/"exch/src/lib.rs"
        src.write_text(src.read_text().replace('"Yes"', '"Yas"').replace('"No"', '"NO"'))
        wrong, literals, _ = build(d/"bad", alt)
    print("two clean builds agree")
    rows = c.eh_frame_records(im.blob)[1]
    records, controls = [], []
    bodies = bytearray()
    for start in NAMES:
        record = check(im, start, funcs, data, rows)
        if start in unwind:
            row, = [r for r in rows if r["start"] == start]
            record["frames"] = frames(im, start, row, *unwind[start])
            record["source_offset"] = len(bodies)
            bodies.extend(funcs[start][1])
            records.append(record)
        else:
            record["source_hex"] = funcs[start][1].hex()
            controls.append(record)
    require(records[0]["copies"] == [COLLECT], "collector duplicate")
    require(records[1]["copies"] == [FOLD, 0x5867d20, 0x58683b0], "fold copies")
    for addr in records[1]["copies"]:
        refs = {o: addr+o-a+struct.unpack_from("<i", im.blob, im.offset(addr)+o)[0]
                for o, _, a, _ in funcs[FOLD][2]}
        print(hex(addr), "register", hex(refs[338]), "drop", hex(refs[438]), "label", hex(refs[207]))
        records[1].setdefault("copy_bindings", []).append(refs)
    _, body, ops = funcs[FOLD]
    _, bad, bad_ops = wrong[FOLD]
    require(len(bad) == len(body) and [r[:3] for r in bad_ops] == [r[:3] for r in ops], "bad layout")
    changes = [(i, a, b) for i, (a, b) in enumerate(zip(body, bad)) if a != b]
    print("label control", changes)
    require(ops[1][3] == ops[2][3] and data[ops[1][3]] == b"Yes"
            and literals[bad_ops[1][3]] == b"Yas", "label bytes")
    require(changes == [(239, 111, 79)], "immediate label")
    doc = dict(target_sha256=c.TARGET, records=records, controls=controls, slots=slots, xrefs=chain,
               label=dict(va=YES, symbol=ops[1][3], source_hex=data[ops[1][3]].hex()),
               negative=dict(source_hex=bad.hex(), operands=bad_ops, label=literals[bad_ops[1][3]].hex(),
                             differences=changes))
    for name, raw in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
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
            id=WINDOW_PREFIX + format(start, "x"), component="exchange", dependency="rust-alloc",
            target="node115", start=start, end=row["end"],
            label=("In-place collection of child registration IDs" if start == COLLECT else
                   "IntoIter::try_fold registering children with Yes and No labels"),
            source=dict(path=path, encoding="binary", offset=row["source_offset"], length=row["end"]-start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 alloc iterator with independent registration closure",
            boundary_basis="Complete #115 FDE and STT_FUNC, direct chain from 0x2c5fa80 via 0x27857a0",
            target_body_sha256=row["target_body_sha256"], evidence=evidence,
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
