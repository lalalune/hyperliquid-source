"""RE-010 #3919. Compare the question validation call shared by three exchange paths."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("event", HERE.parent / "RE-010-i3919-exchange-event-append/census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require
START = 0x3c08a60
SLOT = 0x64e7df8
STRINGS = {0x2c: b"question limit exceeded", 0x80: b"invalid question",
           0x95: b"active question limit exceeded", 0x160: b"invalid fallback outcome"}
HASH = (4, "4hash17", 0x47172c0)
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
SIDE = (4, "4exch5check17", 0x3bf2880)
FIELDS = {START: [
    (0x2c, 2, "Lanon.", 0x7bb293), (0x80, 2, "Lanon.", 0x456be0),
    (0x95, 2, "Lanon.", 0x7bb275), (0xc3, *FREE), (0xd8, *FREE),
    (0x115, *HASH), (0x127, 4, "12get_index_of17", 0x3ed2b10),
    (0x160, 2, "Lanon.", 0x7bb25d), (0x18e, *HASH),
    (0x19e, 4, "12get_index_of17", 0x3ed2180), (0x1bf, *SIDE), (0x1fa, *SIDE),
    (0x292, 4, "drop_in_place$LT$exch..Pair$GT$", 0x3d102b0),
    (0x29a, *event.RESUME)
]}


def build(directory, probe, cold=True):
    args = ["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
            "--locked", "--manifest-path", probe / "Cargo.toml", "-p", "exch", "--lib",
            "--target-dir", directory, "--", "-Csave-temps"]
    if cold:
        args.append("-Cllvm-args=-inline-cold-callsite-threshold=0")
    subprocess.run(args, env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    found, helpers, strings = [], {}, {}
    for path in sorted((directory / "release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx, int) or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                if sym.name != "validate" and not any(k == 4 and role in sym.name
                                                      for _, k, role, _ in FIELDS[START]):
                    continue
                sec = elf.get_section(idx)
                require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "symbol extent")
                rel = elf.get_section_by_name(".rela" + sec.name)
                ops = []
                for r in rel.iter_relocations() if rel else ():
                    ref = table.get_symbol(r["r_info_sym"])
                    name = ref.name
                    offset = r["r_offset"]
                    if ref["st_info"]["type"] == "STT_SECTION":
                        require(not name and not ref["st_value"], "section symbol")
                        name = elf.get_section(ref["st_shndx"]).name
                    if sym.name == "validate" and offset in STRINGS:
                        data = elf.get_section(ref["st_shndx"]).data()
                        require(not ref["st_value"] and data == STRINGS[offset], "source string")
                        strings[offset] = data
                    ops.append((offset, r["r_info_type"], r["r_addend"], name))
                if sym.name != "validate":
                    require(sym.name not in helpers, "duplicate helper")
                    helpers[sym.name] = sec.data(), ops
                    continue
                lsda = elf.get_section_by_name(".gcc_except_table.validate")
                refs = {table.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
                        for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                        if r["r_info_type"] == 2 and not r["r_addend"]}
                at = refs[idx] - 8
                require(refs[elf.get_section_index(lsda.name)] == at + 17, "LSDA PC32")
                eh = elf.get_section_by_name(".eh_frame").data()
                fde = c.frame(eh, at, sec.data_size)
                pos = at + 4 - struct.unpack_from("<I", fde, 4)[0]
                slot = "DW.ref.rust_eh_personality"
                require(refs[elf.get_section_index(".data." + slot)] == pos + 19, "CIE PC32")
                entry, = elf.get_section_by_name(".rela.data." + slot).iter_relocations()
                require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0)
                        and table.get_symbol(entry["r_info_sym"]).name == "rust_eh_personality", "personality")
                found.append(((sym.name, sec.data(), ops), (eh[pos:pos+32], fde, lsda.data())))
    result, = found
    require(strings == STRINGS, "string set")
    return result[0], result[1], helpers


def frames(im, row, cie, fde, lsda):
    c.START = START
    target = c.frame(im.blob, im.offset(row["fde"]), row["end"]-START)
    a, b = c.place_unwind(cie, fde, row, 0x64efa28)
    p = im.offset(row["cie"])
    require(im.blob[p:p+len(a)] == a, "CIE")
    p = im.offset(row["lsda"])
    raw, calls = c.decode(lsda)
    print("FDE", len(b), "vs", len(target), "LSDA", lsda.hex(), calls)
    require(lsda == bytes.fromhex(raw) + b"\0" and im.blob[p:p+len(lsda)] == lsda, "LSDA")
    require(len(b)-len(target) in (0, 4) and b[4:] == target[4:] + bytes(len(b)-len(target)), "FDE")
    for field in ("fde", "lsda", "cie"):
        change = {**row, field: row[field]+4}
        require(c.place_unwind(cie, fde, change, 0x64efa28)[1][4:len(target)] != target[4:], "shift")
    return dict(addresses=row, source=fde.hex(), placed=b.hex(), target=target.hex(),
                cie=cie.hex(), placed_cie=a.hex(), lsda=lsda.hex(), calls=calls)


def callers(im):
    base, text = im.text_bytes()
    hits = []
    for prefix in (b"\xff\x15", b"\xff\x25"):
        i = text.find(prefix)
        while 0 <= i <= len(text)-6:
            if base+i+6+struct.unpack_from("<i", text, i+2)[0] == SLOT:
                require(prefix == b"\xff\x15", "unexpected tail call")
                hits.append(dict(site=base+i, parent=im.fde(base+i), context=text[i-20:i+20].hex()))
            i = text.find(prefix, i+1)
    print("slot sites", [hex(h["site"]) for h in hits])
    require([h["parent"][0] for h in hits] == [0x2c5d0f0, 0x55d6ab0, 0x55d6d60], "caller set")
    require([h["site"] for h in hits] == [0x2c5d14a, 0x55d6b06, 0x55d6db6], "call sites")
    return hits


def measure(im, ops, helpers):
    out = []
    for (o, k, _, sym), (_, _, _, dest) in zip(ops, FIELDS[START], strict=True):
        p = im.offset(dest)
        if k == 2:
            text = STRINGS[o]
            require(im.blob[p:p+len(text)] == text, "target string")
            print(hex(dest), len(text), text.decode())
        if k != 4 or dest == event.RESUME[-1]:
            continue
        body, relocs = helpers[sym.removeprefix(".text.")]
        _, end = im.exact_fde(dest)
        target = im.blob[p:p+end-dest]
        require(all(kind in (2, 4, 9) for _, kind, _, _ in relocs), "helper field width")
        mask = {i for offset, *_ in relocs for i in range(offset, offset+4)}
        diff = None if len(body) != len(target) else [
            i for i in range(len(body)) if i not in mask and body[i] != target[i]]
        print("helper", hex(dest), len(body), "vs", len(target), "outside differences", diff)
        if dest in (0x3ed2b10, 0x3ed2180):
            overflow = (9, "panic_const_add_overflow", 0x64df520)
            bindings = [(174, 2, "anon.", 0x647a958), (180, *overflow),
                        (202, 2, "anon.", 0x647a970), (208, *overflow),
                        (215, 2, "anon.", 0x647a850), (227, 9, "panic_bounds_check", 0x64df620),
                        (234, 2, "anon.", 0x647a940), (240, *overflow)]
            placed = bytearray(body)
            for (off, kind, add, name), (at, typ, role, addr) in zip(relocs, bindings, strict=True):
                require((off, kind, add) == (at, typ, -4) and role in name and
                        body[off:off+4] == bytes(4), "index lookup relocation")
                struct.pack_into("<i", placed, off, addr-dest-off-4)
            require(placed == target, "index lookup placement")
            print("lookup placements", len(bindings), len(placed))
        if dest == 0x3d102b0:
            placed = bytearray(body)
            require(len(relocs) == 2, "drop count")
            for off, kind, add, name in relocs:
                require((kind, add, name) == (9, -4, FREE[1]), "drop relocation")
                struct.pack_into("<i", placed, off, FREE[2]-dest-off-4)
            require(placed == target, "request cleanup")
        out.append(dict(at=o, dest=dest, symbol=sym, target_hex=target.hex(),
                        source_hex=body.hex(), operands=relocs, differences=diff))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    slots = {SLOT: START, 0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "relative relocations")
    hits = callers(im)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = build(d/"a", HERE/"probe")
        require(result == build(d/"b", HERE/"probe"), "two clean builds")
        print("two clean builds agree")
        func, unwind, helpers = result
        rows = c.eh_frame_records(im.blob)[1]
        record = event.check(im, START, {START: func}, rows, FIELDS)
        row, = [r for r in rows if r["start"] == START]
        record["frames"] = frames(im, row, *unwind)
        _, body, ops = func
        require(ops[10][3] == ops[11][3] and ops[6][3] != ops[9][3], "helper roles")
        comparisons = measure(im, ops, helpers)
        require(comparisons[0]["source_hex"] == comparisons[2]["source_hex"], "hash copies")
        first, second = (bytes.fromhex(comparisons[i]["source_hex"]) for i in (1, 3))
        delta = [j for j, (x, y) in enumerate(zip(first, second, strict=True)) if x != y]
        require(delta == [122, 123, 124, 130, 131], "swapped lookup control")
        print("distinct lookup bodies", delta)
        default, _, _ = build(d/"default", HERE/"probe", cold=False)
        print("default cold inlining", len(default[1]))
        require(default == func, "cold inlining equivalence")
        alt = d/"probe"
        shutil.copytree(HERE/"probe", alt)
        for path, root in [(alt/"base/src/lib.rs", HERE.parent), (alt/"Cargo.toml", ROOT)]:
            path.write_text(path.read_text().replace("../../../../", str(root)+"/"))
        src = alt/"exch/src/lib.rs"
        src.write_text(src.read_text().replace(">= 1_000_000", "> 1_000_000"))
        changed, _, _ = build(d/"changed", alt)
        diff = [i for i, (a,b) in enumerate(zip(body, changed[1], strict=True)) if a != b]
        print("allow one million", diff)
        require(diff and all(0x20 <= i < 0x27 for i in diff), "limit control")
    doc = dict(target_sha256=c.TARGET, validation=record, slots=slots, xrefs=hits,
               strings={o:t.decode() for o,t in STRINGS.items()}, helpers=comparisons,
               default=dict(source_hex=default[1].hex(), operands=default[2]),
               changed=dict(source_hex=changed[1].hex(), operands=changed[2], diff=diff))
    for name, raw in [("comparison.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("validate.bin", body)]:
        if args.save:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, "archive " + name)


if __name__ == "__main__":
    main()
