"""RE-010 #3919. Static comparison of the tracker called by register_question."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("event", HERE.parent / "RE-010-i3919-exchange-event-append/census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require
START = 0x3c07ba0
NAMES = {START: "apply"}
HASH = (4, "IndexMap$LT$K$C$V$C$S$GT$4hash17", 0x47172c0)
DROP = (4, "drop_in_place$LT$exch..Question$GT$", 0x3d11a40)
INSERT = "IndexMapCore$LT$K$C$V$GT$11insert_full17"
FIELDS = {START: [
    (0x81, 4, "exch..Question$u20$as$u20$core..clone..Clone", 0x3d37ae0),
    (0xa1, *HASH), (0x111, 4, INSERT, 0x3ecdeb0), (0x178, *DROP),
    (0x195, *HASH), (0x1ab, 4, INSERT, 0x3ecf4e0), (0x22e, *DROP),
    (0x236, *event.RESUME), (0x23c, *event.PANIC)
]}


CLONE = 0x3d37ae0
LOCATION = 0x646f278
PATH = 0x4449e9
CLONE_FIELDS = {CLONE: [
    (0x32, 9, "_rjem_malloc", 0x64df480), (0x4d, 9, "memcpy", 0x64df508),
    (0x67, 9, "_rjem_malloc", 0x64df480), (0x82, 9, "memcpy", 0x64df508),
    (0xa8, 4, "clone_subtree", 0x39247e0), (0xfc, 4, "clone_subtree", 0x3924af0),
    (0x174, 2, "anon.", LOCATION), (0x17a, 9, "unwrap_failed", 0x64df830),
    (0x183, 2, "anon.", LOCATION), (0x189, 9, "unwrap_failed", 0x64df830),
    (0x199, 9, "handle_error", 0x64df498), (0x1a7, 9, "handle_error", 0x64df498),
    (0x1bf, 4, "BTreeMap", 0x392e0b0), (0x1c7, *event.PANIC),
    (0x1e1, 9, "_rjem_sdallocx", 0x64df4a0), (0x1f4, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x1fc, *event.RESUME)
]}


def extract_location(directory, symbol):
    found = []
    for obj in sorted((directory / "release/deps").glob("exch.exch.*rcgu.o")):
        with obj.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for s in table.get_symbol_by_name(symbol) or []:
                if s["st_shndx"] == "SHN_UNDEF":
                    continue
                section = elf.get_section(s["st_shndx"])
                require(s["st_value"] == 0 and s["st_size"] == section.data_size == 24,
                        "Location extent")
                r, = elf.get_section_by_name(".rela"+section.name).iter_relocations()
                require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0),
                        "path R_X86_64_64")
                dest = table.get_symbol(r["r_info_sym"])
                pos = dest["st_value"]
                raw = elf.get_section(dest["st_shndx"]).data()[pos:pos+dest["st_size"]]
                found.append((section.data(), dest.name, raw))
    location, = found
    return location


def check_clone(im, rows, funcs, frames, location):
    raw, symbol, path = location
    pointer, length, line, col = struct.unpack("<QQII", raw)
    require((pointer, length, line, col) == (0, 90, 306, 46), "Location fields")
    require(len(path) == length+1 and path[-1] == 0, "path terminator")
    p, q = im.offset(LOCATION), im.offset(PATH)
    require(raw == im.blob[p:p+24] and path[:length] == im.blob[q:q+length], "Location data")
    print("clone Location", hex(LOCATION), hex(PATH), path[:-1].decode(), line, col)
    row, = [r for r in rows if r["start"] == CLONE]
    unwind = event.frames(im, CLONE, row, *frames[CLONE], sizes=(64, 51))
    ops = funcs[CLONE][2]
    require(ops[4][3] != ops[5][3] and ops[6][3] == ops[8][3], "clone symbols")
    source = funcs[CLONE][1]
    linked = bytearray(source)
    for (off, kind, add, name), (o, k, role, target) in zip(ops, CLONE_FIELDS[CLONE], strict=True):
        require((off, kind, add) == (o, k, -4) and role in name and
                source[o:o+4] == bytes(4), "clone relocation")
        struct.pack_into("<i", linked, o, target-CLONE-o-4)
    p = im.offset(CLONE)
    require(linked == im.blob[p:p+row["end"]-CLONE], "placed clone")
    for off, *_ in ops:
        bad = linked.copy()
        bad[off] ^= 1
        require(bad != im.blob[p:p+len(linked)], "changed operand")
    print("clone placed", len(linked), "fields", len(ops))
    return dict(frames=unwind, location=raw.hex(), path_symbol=symbol, path_hex=path.hex(),
                destinations=CLONE_FIELDS[CLONE], placed_hex=linked.hex())


def build(directory):
    helpers = {}
    sections = {}

    def collect(elf, table, sym, sec):
        if sym.name == "apply":
            for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                ref = table.get_symbol(r["r_info_sym"])
                if not ref.name:
                    require(ref["st_info"]["type"] == "STT_SECTION" and ref["st_value"] == 0,
                            "local section operand")
                    idx = ref["st_shndx"]
                    fn, = [t for t in table.iter_symbols() if t["st_shndx"] == idx and
                           t["st_info"]["type"] == "STT_FUNC" and t["st_value"] == 0]
                    require(elf.get_section(idx).name == ".text." + fn.name, "section function")
                    sections[r["r_offset"]] = fn.name
        if not any(role in sym.name for _, _, role, _ in FIELDS[START][:7]):
            return
        require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "helper extent")
        rel = elf.get_section_by_name(".rela" + sec.name)
        ops = [] if rel is None else [
            (r["r_offset"], r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"]).name)
            for r in rel.iter_relocations()]
        helpers.setdefault(sym.name, []).append((sec.data(), ops))

    funcs, frames = event.build(directory, HERE / "probe", {**NAMES, CLONE: FIELDS[START][0][2]}, collect)
    name, body, ops = funcs[START]
    require(set(sections) == {0x81, 0x178, 0x22e}, "section operands")
    funcs[START] = name, body, [(o, k, a, sym or sections[o]) for o, k, a, sym in ops]
    return funcs, frames, helpers, extract_location(directory, funcs[CLONE][2][6][3])


def measure(im, edges, helpers):
    """Preserve each callee comparison, including misses. No secondary credit."""
    results = []
    for i, (_, _, _, addr) in enumerate(FIELDS[START][:6]):
        symbol = edges[i][3].removeprefix(".text.")
        _, end = im.exact_fde(addr)
        p = im.offset(addr)
        target = im.blob[p:p+end-addr]
        candidates = helpers.get(symbol, [])
        require(candidates, "missing callee " + symbol)
        require(len({body for body, _ in candidates}) == 1, "conflicting helper definitions")
        for body, ops in candidates:
            require(all(k in (2, 4, 9) for _, k, _, _ in ops), "field width")
            mask = {j for o, *_ in ops for j in range(o, o+4)}
            diff = None if len(body) != len(target) else [
                j for j in range(len(body)) if j not in mask and body[j] != target[j]]
            require((len(body), len(target)) == [
                (512, 512), (355, 371), (1240, 1363), (213, 213), (355, 371), (909, 924)
            ][i] and not diff, "callee order or code changed")
            print("helper", hex(addr), len(body), "vs", len(target), "outside differences",
                  None if diff is None else len(diff))
            results.append(dict(address=addr, symbol=symbol, target_hex=target.hex(),
                                source_hex=body.hex(), operands=ops, differences=diff))
    return results


def callers(im):
    base, text = im.text_bytes()
    hits = []
    for prefix, slot in [(b"\xff\x15", 0x64e7e00), (b"\xff\x25", 0x64e7e00)]:
        i = text.find(prefix)
        while 0 <= i <= len(text)-6:
            if base+i+6+struct.unpack_from("<i", text, i+2)[0] == slot:
                hits.append(dict(site=base+i, parent=im.fde(base+i), context=text[i-20:i+20].hex()))
            i = text.find(prefix, i+1)
    print("slot sites", [hex(h["site"]) for h in hits])
    require([h["parent"][0] for h in hits] == [0x2c5d0f0, 0x55d6ab0, 0x55d6d60], "caller set")
    require([h["site"] for h in hits] == [0x2c5d28b, 0x55d6c38, 0x55d6ee8], "call sites")
    return hits


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    slots = {0x64e7e00: START, 0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
    slots.update({LOCATION: PATH, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
                  0x64df830: 0x1680c10, 0x64df4a0: 0x635de30})
    elf = c.ELFFile(event.BytesIO(im.blob))
    section = elf.get_section_by_name(".rela.dyn")
    ref, = [r for r in section.iter_relocations() if r["r_offset"] == 0x64df508]
    require(ref["r_info_type"] == 6 and ref["r_addend"] == 0 and
            elf.get_section(section["sh_link"]).get_symbol(ref["r_info_sym"]).name == "memcpy",
            "memcpy GLOB_DAT")
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "relative relocations")
    refs = callers(im)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = build(d/"a")
        require(result == build(d/"b"), "two builds")
        funcs, frames, helpers, location = result
        alt = d/"probe"
        shutil.copytree(HERE/"probe", alt)
        for path, root in [(alt/"base/src/lib.rs", HERE.parent), (alt/"Cargo.toml", ROOT)]:
            path.write_text(path.read_text().replace("../../../../", str(root)+"/"))
        src = alt/"exch/src/lib.rs"
        src.write_text(src.read_text().replace(".saturating_add(1)", ".wrapping_add(1)"))
        wrong, _ = event.build(d/"bad", alt, NAMES)
        src.write_text(src.read_text().replace(".wrapping_add(1)", ".saturating_add(1)")
                       .replace("&std::mem::ManuallyDrop<Prepared>", "std::mem::ManuallyDrop<Prepared>"))
        owned, _ = event.build(d/"owned", alt, NAMES)
    print("two clean builds agree")
    rows = c.eh_frame_records(im.blob)[1]
    record = event.check(im, START, funcs, rows, FIELDS)
    row, = [r for r in rows if r["start"] == START]
    record["frames"] = event.frames(im, START, row, *frames[START], sizes=(28, 17))
    _, body, edges = funcs[START]
    require(edges[3][3] == edges[6][3] and edges[2][3] != edges[5][3], "symbol bindings")
    _, bad, bad_ops = wrong[START]
    print("wrapping increment", len(bad))
    require(len(bad) != len(body), "negative control")
    _, moved, moved_ops = owned[START]
    print("by-value input", len(moved))
    require(len(moved) == 488, "by-value control")
    require(edges[0][3] == funcs[CLONE][0], "clone binding")
    clone = check_clone(im, rows, funcs, frames, location)
    doc = dict(clone=clone, by_value=dict(source_hex=moved.hex(), operands=moved_ops), target_sha256=c.TARGET, application=record, slots=slots, xrefs=refs,
               helpers=measure(im, edges, helpers), negative=dict(source_hex=bad.hex(), operands=bad_ops))
    for name, raw in [("comparison.json", (json.dumps(doc, indent=2)+"\n").encode()), ("apply.bin", body)]:
        if args.save:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, "archive " + name)


if __name__ == "__main__":
    main()
