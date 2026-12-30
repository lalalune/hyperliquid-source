"""RE-010 #3919. Outcome registration record append and partial array cleanup."""
import argparse
from io import BytesIO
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

WINDOW_PREFIX = "node115-i3919-event-append-"
APPEND, PARTIAL, EVENT = 0x241b120, 0x239dc90, 0x24388c0
NAMES = {APPEND: "4exch6append17", PARTIAL: "12partial_drop17", EVENT: "drop_in_place$LT$exch..Event$GT$"}
RESUME = (4, "_Unwind_Resume", 0x63f0a50)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
FIELDS = {
    EVENT: [(o, 9, "_rjem_sdallocx", 0x64df4a0) for o in (57, 78, 99, 127, 156, 177)]
           + [(o, 4, "BTreeMap", 0x24722c0) for o in (186, 205, 220)]
           + [(228, *RESUME), (234, *PANIC)],
    APPEND: [(89, 9, "memcpy", 0x64df508), (128, 4, "do_reserve_and_handle", 0x231e050),
             (160, 4, NAMES[PARTIAL], PARTIAL), (168, *RESUME), (174, *PANIC)],
    PARTIAL: [(65, 4, NAMES[EVENT], EVENT), (96, 4, NAMES[EVENT], EVENT), (109, *RESUME), (115, *PANIC)],
}


def build(directory, probe, names=NAMES, observe=None):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe / "Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", directory, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    funcs, unwind = {}, {}
    for path in sorted((directory / "release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx, int) or not sym["st_size"]:
                    continue
                sec = elf.get_section(idx)
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                if observe is not None:
                    observe(elf, table, sym, sec)
                for start, pattern in names.items():
                    if pattern in sym.name:
                        break
                else:
                    continue
                require(start not in funcs and sym["st_size"] == sec.data_size and sym["st_value"] == 0,
                        "unique body extent")
                ops = [(r["r_offset"], r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"]).name)
                       for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations()]
                funcs[start] = sym.name, sec.data(), ops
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
    require(funcs.keys() == names.keys(), "missing function")
    return funcs, unwind


def frames(im, start, row, cie, fde, lsda, sizes=None):
    c.START = start
    target = c.frame(im.blob, im.offset(row["fde"]), row["end"]-start)
    p = im.offset(row["lsda"])
    # Omitted landing-pad base, PC-relative indirect type table, ULEB128 call sites.
    n, sites = sizes or {APPEND: (32, 20), PARTIAL: (24, 12), EVENT: (36, 22)}[start]
    require(len(lsda) == n and lsda[:4] == bytes([255, 155, n-7, 1]), "LSDA header")
    require(lsda[4] == sites and
            lsda[5+lsda[4]:] == b"\x7f" + bytes(n-6-lsda[4]), "empty filter")
    _, calls = c.decode(bytes.fromhex("ffff01") + lsda[4:])
    table = lsda.hex(), calls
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


def check(im, start, funcs, rows, fields=FIELDS, expected_copies=1):
    name, body, ops = funcs[start]
    _, end = im.exact_fde(start)
    pos = im.offset(start)
    target = im.blob[pos:pos+end-start]
    require(len(body) == len(target) and len(ops) == len(fields[start]), "extent")
    masks = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in ops]

    def valid(blob, relocs):
        placed = bytearray(body)
        for (off, kind, add, sym), (at, typ, role, dest) in zip(relocs, fields[start], strict=True):
            if (off, kind, add) != (at, typ, -4) or role not in sym:
                return False
            if dest in funcs and funcs[dest][0] != sym:
                return False
            if body[off:off+4] != bytes(4):
                return False
            struct.pack_into("<i", placed, off, dest + add - start - off)
        return placed == blob

    require(valid(target, ops), "operand placement " + hex(start))
    require(not valid(target[:-1], ops) and not valid(target+b"x", ops), "extent mutation")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "byte mutation")
    for i, (o, k, a, sym) in enumerate(ops):
        for wrong in [(o, k, a, "wrong"), (o, k, a+1, sym)]:
            require(not valid(target, ops[:i]+[wrong]+ops[i+1:]), "operand mutation")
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
    bindings = []
    for addr in copies:
        dests = [addr+o+4+struct.unpack_from("<i", im.blob, im.offset(addr)+o)[0] for o, *_ in ops]
        differences = [(o, d) for d, (o, _, _, expected) in zip(dests, fields[start]) if d != expected]
        bindings.append(dict(address=addr, destinations=dests, differences=differences))
        if differences:
            require(start == EVENT and differences == [(o, 0x5242f10) for o in (186, 205, 220)],
                    "unreviewed twin")
            print("distinct tree binding", hex(addr), hex(differences[0][1]))
    require(len(copies) == (6 if start == EVENT else expected_copies), "copy count")
    return dict(start=start, end=end, symbol=name, source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=metrics,
                relocations=masks, operands=ops, destinations=fields[start], copies=copies, bindings=bindings,
                rejected=dict(bytes=len(body), extents=2, symbols=len(ops), addends=len(ops)))


def callers(im):
    base, text = im.text_bytes()
    jumps = {0x242943a: 0x2429210, 0x242a246: 0x2429fd0, 0x242b7a6: 0x242b530}
    events = {0x239dcd0: PARTIAL, 0x239dcef: PARTIAL, 0x241a399: 0x2419810, 0x241b077: 0x241a3c0, **jumps}
    edges = {EVENT: list(events), APPEND: [0x2c5e288], PARTIAL: [0x241b1bf, 0x2c22709, 0x2c5d488]}
    hits = {k: [] for k in edges}
    for opcode in (b"\xe8", b"\xe9"):
        i = text.find(opcode)
        while 0 <= i <= len(text)-5:
            dest = base + i + 5 + struct.unpack_from("<i", text, i+1)[0]
            if dest in edges:
                require(opcode == (b"\xe9" if base+i in jumps else b"\xe8"), "unexpected jump")
                hits[dest].append(base+i)
            i = text.find(opcode, i+1)
    require(hits == edges, "unexpected direct references " + str(hits))
    chain = []
    for parent, site, dest in [(0x2c5d4b0, 0x2c5e288, APPEND), (APPEND, 0x241b1bf, PARTIAL),
                               (0x2c21ec0, 0x2c22709, PARTIAL), (0x2c5d0f0, 0x2c5d488, PARTIAL),
                               (0x2c5d4b0, 0x2c5e2ba, 0x241a3c0), (0x2c5d0f0, 0x2c5d45c, 0x241a3c0),
                               (0x2c5fa80, 0x2c60434, 0x2c5d0f0), (0x2c5fa80, 0x2c60471, 0x2c21ec0),
                               *((parent, site, EVENT) for site, parent in events.items())]:
        p = im.offset(site)
        require(im.fde(site) == im.exact_fde(parent), "caller")
        require(im.blob[p] == (233 if site in jumps else 232) and site+5+struct.unpack_from("<i", im.blob, p+1)[0] == dest, "call")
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
    slots = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
    elf = c.ELFFile(BytesIO(im.blob))
    section = elf.get_section_by_name(".rela.dyn")
    ref, = [r for r in section.iter_relocations() if r["r_offset"] == 0x64df508]
    require(ref["r_info_type"] == 6 and ref["r_addend"] == 0 and
            elf.get_section(section["sh_link"]).get_symbol(ref["r_info_sym"]).name == "memcpy", "GLOB_DAT")
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "GOT slots")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = build(d/"a", HERE/"probe")
        require(result == build(d/"b", HERE/"probe"), "two builds")
        funcs, unwind = result
        alt = d/"probe"
        shutil.copytree(HERE/"probe", alt)
        shared = alt/"base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent)+"/"), encoding="utf-8")
        src = alt/"exch/src/lib.rs"
        src.write_text(src.read_text(encoding="utf-8").replace("Event(Event) = 7", "Event(Event) = 8"), encoding="utf-8")
        wrong, _ = build(d/"bad", alt)
        automatic = src.read_text(encoding="utf-8").split("use std::mem::ManuallyDrop;")[0]
        src.write_text(automatic.replace("ManuallyDrop<Row>", "Row").replace("ManuallyDrop<Details>", "Details")
                       .replace("Event(Event) = 8", "Event(Event) = 7"), encoding="utf-8")
        baseline, _ = build(d/"auto", alt)
    print("two clean builds agree")
    rows = c.eh_frame_records(im.blob)[1]
    records, bodies = [], bytearray()
    for start in (APPEND, PARTIAL, EVENT):
        record = check(im, start, funcs, rows)
        row, = [r for r in rows if r["start"] == start]
        record["frames"] = frames(im, start, row, *unwind[start])
        record["source_offset"] = len(bodies)
        bodies.extend(funcs[start][1])
        records.append(record)
        print("copies", [hex(a) for a in record["copies"]])
    _, body, ops = funcs[APPEND]
    _, bad, bad_ops = wrong[APPEND]
    require(len(bad) == len(body) and [r[:3] for r in bad_ops] == [r[:3] for r in ops], "bad layout")
    changes = [(i, a, b) for i, (a, b) in enumerate(zip(body, bad)) if a != b]
    print("record tag control", changes)
    require(changes == [(67, 7, 8)], "record tag")
    start, end = im.exact_fde(EVENT)
    name, drop, fields = baseline[EVENT]
    target = im.blob[im.offset(start):im.offset(start)+end-start]
    print("automatic drop control", hex(start), len(drop), "vs", end-start)
    require(len(drop) == 239 and len(target) == 238, "review residual")
    require(len({sym for _, _, _, sym in funcs[EVENT][2] if "BTreeMap" in sym}) == 1, "tree symbol")
    doc = dict(tree=im.exact_fde(0x24722c0), target_sha256=c.TARGET, records=records, slots=slots, xrefs=chain,
               memcpy=dict(slot=0x64df508, kind="GLOB_DAT"), reserve=im.exact_fde(0x231e050),
               automatic_drop=dict(start=start, end=end, symbol=name, source_hex=drop.hex(), operands=fields,
                              target_hex=target.hex()),
               negative=dict(source_hex=bad.hex(), operands=bad_ops, differences=changes))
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
            id=WINDOW_PREFIX + format(start, "x"), component="exchange",
            dependency="rust-alloc" if start == APPEND else "rust-core",
            target="node115", start=start, end=row["end"],
            label=("Extend outcome records from a mapped singleton array" if start == APPEND else
                   "PartialDrop of remaining outcome events in array iterator" if start == PARTIAL else
                   "drop_in_place for outcome event payloads"),
            source=dict(path=path, encoding="binary", offset=row["source_offset"], length=row["end"]-start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 iterator probe with independent outcome event layout",
            boundary_basis="Complete #115 FDE and STT_FUNC, registration via 0x2c5d4b0",
            target_body_sha256=row["target_body_sha256"], evidence=evidence,
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
