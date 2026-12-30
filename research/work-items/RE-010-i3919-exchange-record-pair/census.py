"""RE-010 #3919. Compare two node #115 record dispatchers and their element glue."""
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
WINDOW_PREFIX = "node115-i3919-record-pair-"
WIDE, SMALL = 0x22feb40, 0x22fcdc0
LAYOUTS = {WIDE: (0x5e9d2c, 0x23023a0, 648), SMALL: (0x5e9d0c, 0x23007c0, 632)}
FREE = (9, "_rjem_sdallocx", 0x64df4a0)


def build(directory, probe, inspect_cursor=False):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe / "Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", directory, "--", "-Csave-temps", "-Cllvm-args=-inline-cold-callsite-threshold=0"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    found = {}
    for obj in sorted((directory/"release/deps").glob("exch.exch.*rcgu.o")):
        with obj.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")

            def relocs(name):
                for r in elf.get_section_by_name(".rela"+name).iter_relocations():
                    sym = table.get_symbol(r["r_info_sym"])
                    yield (r["r_offset"], r["r_info_type"], r["r_addend"],
                           sym.name or elf.get_section(sym["st_shndx"]).name)

            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "exch..Record$GT$17" in sym.name:
                    key = "record"
                elif "exch..Owned$LT$T" in sym.name:
                    key = "element"
                elif "10dying_next17" in sym.name:
                    key = sym.name
                else:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(key not in found and sym["st_value"] == 0 and sym["st_size"] == sec.data_size,
                        "complete unique STT_FUNC " + key)
                func = sym.name, sec.data(), list(relocs(sec.name))
                if key == sym.name:
                    found[key] = func
                    if not inspect_cursor or sec.data_size != 938:
                        continue
                    locations = {}
                    for off, kind, _, label in func[2]:
                        if kind == 2:
                            data = elf.get_section_by_name(label).data()
                            ref, = relocs(label)
                            length, = struct.unpack_from("<Q", data, 8)
                            path = elf.get_section_by_name(ref[3]).data()[ref[2]:ref[2]+length]
                            locations[off] = data, ref, path
                    found["locations"] = locations
                refs = {name: off for off, kind, add, name in relocs(".eh_frame") if kind == 2 and add == 0}
                at = refs[sec.name] - 8
                eh = elf.get_section_by_name(".eh_frame").data()
                n, delta = struct.unpack_from("<II", eh, at)
                pos = at + 4 - delta
                fde = eh[at:at+4+n]
                require(struct.unpack_from("<I", fde, 12)[0] == len(func[1]), "frame size")
                if key == "element":
                    require(fde[16] == 0, "no LSDA")
                    found[key] = func, eh[pos:pos+24], fde
                    continue
                lsda = ".gcc_except_table." + sym.name
                slot = "DW.ref.rust_eh_personality"
                require(refs[lsda] == at+17 and refs.get(slot, refs.get(".data."+slot)) == pos+19, "CFI refs")
                require(list(relocs(".data."+slot)) == [(0, 1, 0, "rust_eh_personality")], "personality")
                if key == sym.name:
                    found["cursor_frame"] = eh[pos:pos+32], fde, elf.get_section_by_name(lsda).data()
                    continue
                ro = ".rodata." + sym.name
                require(elf.get_section_by_name(ro).data() == bytes(32), "unplaced table")
                found[key] = func, eh[pos:pos+32], fde, elf.get_section_by_name(lsda).data(), list(relocs(ro))
    cursor = found["record"][0][2][9][3]
    result = dict(record=found["record"], element=found["element"], cursor=found[cursor])
    if inspect_cursor:
        result.update(cursor_frame=found["cursor_frame"], locations=found["locations"])
    return result


def edges(im):
    base, text = im.text_bytes()
    hits = {a: [] for a in (WIDE, SMALL, 0x23007c0)}
    for code in (b"\xe8", b"\xe9"):
        i = text.find(code)
        while 0 <= i < len(text)-4:
            at = base+i
            dest = at+5+struct.unpack_from("<i", text, i+1)[0]
            if dest in hits:
                hits[dest].append(dict(site=at, parent=im.fde(at), bytes=text[i-12:i+16].hex()))
            i = text.find(code, i+1)
    require([len(h) for h in hits.values()] == [20, 14, 20], "E8/E9 candidate counts")
    for site, parent, dest in [(0x2c8a840, 0x2c8a810, WIDE), (0x2c8a8a0, 0x2c8a810, WIDE),
                               (0x2c86c70, 0x2c86c40, SMALL), (0x2c86cd0, 0x2c86c40, SMALL),
                               (0x2beea63, 0x2bee760, 0x23007c0)]:
        hit, = [h for h in hits[dest] if h["site"] == site]
        require(hit["parent"] == im.exact_fde(parent), "caller FDE")
        pos = im.offset(site)
        if dest in LAYOUTS:
            stride = struct.pack("<I", LAYOUTS[dest][2]+64)
            lea = (b"\x4c\x8d\xa7" if site-parent == 0x30 else b"\x49\x8d\xac\x24")
            require(im.blob[pos-7-len(lea):pos-3] == lea+stride, "outer vector increment")
            require(im.blob[pos+18:pos+25] == b"\x48\x69\xf0"+stride, "outer capacity scale")
            hit["outer_imul"] = im.blob[pos+18:pos+25].hex()
        else:
            require(im.blob[pos+5:pos+12] == bytes.fromhex("4881c378020000"), "independent 632 loop")
    return hits


def frames(im, row, cie, fde, lsda=None):
    addr = row["start"]
    size = row["end"] - addr
    p = im.offset(row["fde"])
    target = im.blob[p:p+4+struct.unpack_from("<I", im.blob, p)[0]]
    if lsda is not None:
        c.START = addr
        a, b = c.place_unwind(cie, fde, row, 0x64efa28)
        pos = im.offset(row["lsda"])
        require(c.frame(im.blob, p, size) == target and im.blob[pos:pos+len(lsda)] == lsda, "LSDA")
        _, calls = c.decode(lsda)
        pads = [0x3a8] if addr == 0x24432e0 else [0x352, 0x348]
        require(len(lsda) == (20 if addr == 0x24432e0 else 36) and [r[2] for r in calls if r[2]] == pads, "landing pads")
    else:
        require(row["lsda"] is None and fde[8:12] == bytes(4), "no LSDA")
        a, b, calls = cie, bytearray(fde), []
        struct.pack_into("<Ii", b, 4, row["fde"]+4-row["cie"], addr-row["fde"]-8)
    p = im.offset(row["cie"])
    print(hex(addr), "CIE", len(a), "FDE", len(b), "target", len(target), "calls", calls)
    require(im.blob[p:p+len(a)] == a and len(b)-len(target) in (0, 4)
            and b[4:] == target[4:] + bytes(len(b)-len(target)), "placed unwind")
    return dict(addresses=row, cie=cie.hex(), placed_cie=a.hex(), fde=fde.hex(),
                placed_fde=b.hex(), target=target.hex(), lsda=(lsda or b"").hex(), calls=calls)


def jump_table(im, addr, name, ops):
    base = LAYOUTS[addr][0]
    p = im.offset(base)
    target = im.blob[p:p+32]

    def valid(data, fields):
        if len(fields) != 8:
            return False
        buf = bytearray(32)
        for i, (off, kind, add, sym) in enumerate(fields):
            if (off, kind, sym) != (i*4, 2, ".text."+name) or not 0 <= add-off < 877:
                return False
            struct.pack_into("<i", buf, off, addr+add-base-off)
        return buf == data

    require(valid(target, ops), "jump table")
    for i in range(32):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "table corruption")
    for i, (o, k, a, s) in enumerate(ops):
        for changed in [(o, k, a, "wrong"), (o, k, a+1, s)]:
            require(not valid(target, ops[:i]+[changed]+ops[i+1:]), "table relocation mutation")
    entries = [base+d for d in struct.unpack("<8i", target)]
    print(hex(base), "cases", [hex(x) for x in entries])
    return dict(address=base, operands=ops, target=target.hex(), entries=entries)


def verify(im, rows, addr, result):
    table, elem, stride = LAYOUTS[addr]
    rec, cie, fde, lsda, jumps = result["record"]
    ent, ec, ef = result["element"]
    cursor, body, ops = result["cursor"]
    funcs = {addr: rec, elem: ent, 0x24432e0: result["cursor"]}
    node = (4, "exch..Node$GT$", 0x230af10)
    entry = (4, "exch..Owned$LT$T", elem)
    tree = (4, "10dying_next17", 0x24432e0)
    fields = {
        addr: [(46, 2, ".rodata."+rec[0], table), (81, *entry), (107, 4, "exch..Event$GT$", 0x230e2d0),
               (128, *FREE), (180, *entry), (280, *node), (489, *FREE), (556, *node), (607, *FREE),
               (641, *tree), (668, *FREE), (695, *tree), (834, *FREE),
               (865, 4, "exch..Optional$LT$", 0x23125c0), (873, *event.RESUME)],
        elem: [(i, *FREE) for i in (39, 80, 116, 163)]
    }
    require(rec[2][5][3] == rec[2][7][3] and len(rec[1]) == 877 and len(ent[1]) == 175, "shape")
    r = event.check(im, addr, funcs, rows, fields)
    e = event.check(im, elem, funcs, rows, fields)
    r["jump_table"] = jump_table(im, addr, rec[0], jumps)
    r["frames"] = frames(im, next(row for row in rows if row["start"] == addr), cie, fde, lsda)
    e["frames"] = frames(im, next(row for row in rows if row["start"] == elem), ec, ef)
    p = im.offset(0x24432e0)
    require(len(body) == im.exact_fde(0x24432e0)[1]-0x24432e0, "cursor extent")
    target = im.blob[p:p+len(body)]
    diff = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
    require(diff[0] == 23 and all(not o <= 23 < o+4 for o, *_ in ops), "cursor mismatch control")
    print("cursor residual", len(body), "raw differences", len(diff), "first", diff[0])
    r["cursor_negative"] = dict(symbol=cursor, operands=ops, source=body.hex(), target=target.hex(),
                                first_difference=diff[0], raw_differences=len(diff))
    r["stride"] = stride
    return r, e


def cursor_control(im, rows, result, primary):
    """Does a second partition of the same record code produce the target cursor?"""
    addr = 0x24432e0
    func = result["cursor"]
    record = result["record"][0]
    require(record[1] == primary["record"][0][1] and
            [op[3] for op in record[2] if op[0] in (641, 695)] == [func[0]]*2, "cursor provenance")
    wrapper = result["element"][0]
    require(len(wrapper[1]) == 5 and wrapper[1][0] == 233 and "exch..Entry" in wrapper[2][0][3],
            "outlined element control")
    fields = [(o, *FREE) for o in (229, 298, 499, 904)]
    locations = []
    rel = im.relative()
    for off, dest, line, column in [(911, 0x642fba8, 600, 48), (926, 0x642fc20, 198, 39)]:
        fields.extend([(off, 2, ".data.rel.ro.", dest), (off+6, 9, "unwrap_failed", 0x64df830)])
        loc, ref, path = result["locations"][off]
        require(ref[:3] == (0, 1, 0) and ref[3].startswith(".rodata") and rel[dest] == 0x43a956,
                "Location pointer")
        require(loc == struct.pack("<QQII", 0, len(path), line, column), "Location fields")
        p, q = im.offset(dest), im.offset(rel[dest])
        require(loc == im.blob[p:p+24] and path == im.blob[q:q+95] and path.endswith(b"btree/navigate.rs"),
                "Location contents")
        locations.append(dict(address=dest, bytes=loc.hex(), ref=ref, path=path.decode(), path_va=rel[dest]))
    require(rel[0x64df830] == 0x1680c10, "unwrap slot")
    row, = [r for r in rows if r["start"] == addr]
    checked = event.check(im, addr, {addr: func}, [row], {addr: fields})
    checked.update(source=func[1].hex(), locations=locations, record_operands=record[2],
                   wrapper=dict(bytes=wrapper[1].hex(), ops=wrapper[2]),
                   frames=frames(im, row, *result["cursor_frame"]))
    return checked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    refs = edges(im)
    rows = c.eh_frame_records(im.blob)[1]
    slots = {0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0}
    rela = im.relative()
    require(all(rela[k] == v for k, v in slots.items()), "relative slots")
    records, bodies, results = [], bytearray(), {}
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        for addr, delta in [(WIDE, 0), (SMALL, 8)]:
            d = Path(tmp)/str(delta)
            probe = d/"probe"
            shutil.copytree(HERE/"probe", probe)
            base = probe/"base/src/lib.rs"
            base.write_text(base.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent)+"/"), encoding="utf-8")
            src = probe/"exch/src/lib.rs"
            src.write_text(src.read_text(encoding="utf-8").replace("DELTA: usize = 0", f"DELTA: usize = {delta}"), encoding="utf-8")
            results[addr] = result = build(d/"a", probe)
            require(result == build(d/"b", probe), "two builds")
            print("two builds agree, DELTA", delta)
            pair = verify(im, rows, addr, result)
            for row, key in zip(pair, ["record", "element"], strict=True):
                row["source_offset"] = len(bodies)
                bodies.extend(result[key][0][1])
                records.append(row)
        alt = Path(tmp)/"0/probe"
        manifest = alt/"Cargo.toml"
        manifest.write_text(manifest.read_text(encoding="utf-8").replace("units = 16", "units = 2"), encoding="utf-8")
        result = build(Path(tmp)/"two", alt, True)
        require(result == build(Path(tmp)/"repeat", alt, True), "two-CGU repeat")
        control = cursor_control(im, rows, result, results[WIDE])
    controls = {}
    for key in ("record", "element"):
        a, b = [results[x][key][0][1] for x in (WIDE, SMALL)]
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
        print("swapped", key, diff)
        offsets = [187, 212] if key == "record" else [10, 27, 55, 62, 71, 87, 104, 122, 132, 144]
        require([i for i, _, _ in diff] == offsets, "wrong-layout control")
        for addr, other in [(WIDE, b), (SMALL, a)]:
            at = addr if key == "record" else LAYOUTS[addr][1]
            pos = im.offset(at)
            ops = results[addr][key][0][2]
            require(all(all(not o <= i < o+4 for o, *_ in ops) and im.blob[pos+i] != other[i]
                        for i in offsets), "wrong layout rejected outside fields")
        controls[key] = diff
    doc = dict(target_sha256=c.TARGET, records=records, direct_candidates=refs, slots=slots,
               cursor_two_cgus=control, cross_layout=controls, callees=[im.exact_fde(x) for x in (0x230af10, 0x230e2d0, 0x24432e0, 0x23125c0)])
    for name, data in (("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.save:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "archive "+name)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    bodies, census = path+"/bodies.bin", path+"/census.json"
    windows = []
    for index, row in enumerate(records):
        addr = row["start"]
        if addr == 0x23023a0:
            continue  # already counted by the entry-drop packet
        label = (str(row["stride"]+64)+"-byte record drop with " + str(row["stride"]) + "-byte elements"
                 if addr in LAYOUTS else "632-byte record element drop with two 288-byte halves")
        windows.append(dict(id=WINDOW_PREFIX+format(addr, "x"), component="exchange", dependency="rust-core",
                            target="node115", start=addr, end=row["end"], label=label,
                            source=dict(path=bodies, encoding="binary", offset=row["source_offset"],
                                        length=row["end"]-addr, body_sha256=row["source_body_sha256"]),
                            source_kind="Rust 1.95.0 record cleanup with independent layout",
                            boundary_basis="Complete #115 FDE and STT_FUNC with vector loop and table controls",
                            target_body_sha256=row["target_body_sha256"], evidence=census,
                            relocations=dict(path=census, pointer=["records", index, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


if __name__ == "__main__":
    main()
