"""RE-010 #3919. Seven and eight table entries, two route widths and two ABIs."""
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
spec = spec_from_file_location("event", HERE.parent/"RE-010-i3919-exchange-event-append/census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require
WINDOW_PREFIX = "node115-i3919-flush-records-"
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
# Table, width adjustment, cfg, caller, site.
CASES = {
    0x242b530: (0x5ecb18, 0, "extra_case", 0x2c31ae0, 0x2c31c2b),
    0x2429fd0: (0x5ecaf8, 8, "extra_case", 0x2c31910, 0x2c31ab0),
    0x2429210: (0x5ecadc, 8, "", 0x2419810, 0x241a2b9),
    0x282bee0: (0x5f6030, 0, "release_record", 0x241a3c0, 0x241ae83),
    0x282c3a0: (0x5f604c, 8, "release_record", 0x2419810, 0x2419bac),
}


def build(directory, probe, cfg):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe/"Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", directory, "--", "-Csave-temps", *(["--cfg", cfg] if cfg else [])],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    results = []
    definitions = {}
    for obj in sorted((directory/"release/deps").glob("exch.exch.*rcgu.o")):
        with obj.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")

            def relocs(name):
                for r in elf.get_section_by_name(".rela"+name).iter_relocations():
                    sym = table.get_symbol(r["r_info_sym"])
                    if not sym.name:
                        require(sym["st_info"]["type"] == "STT_SECTION" and not sym["st_value"], "section")
                    yield (r["r_offset"], r["r_info_type"], r["r_addend"],
                           sym.name or elf.get_section(sym["st_shndx"]).name)

            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                definitions[sec.name] = definitions[sym.name] = sec.data()
                if sym.name != "consume" and "drop_in_place$LT$exch..Record$GT$" not in sym.name:
                    continue
                require((sym.name == "consume") == (cfg == "release_record"), "ABI")
                require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "complete STT_FUNC")
                func = sym.name, sec.data(), list(relocs(sec.name))
                refs = {name: off for off, kind, add, name in relocs(".eh_frame") if kind == 2 and add == 0}
                at = refs[sec.name] - 8
                eh = elf.get_section_by_name(".eh_frame").data()
                fde = c.frame(eh, at, len(func[1]))
                pos = at + 4 - struct.unpack_from("<I", fde, 4)[0]
                lsda = ".gcc_except_table." + sym.name
                slot = "DW.ref.rust_eh_personality"
                require(refs[lsda] == at+17 and refs.get(slot, refs.get(".data."+slot)) == pos+19, "CFI refs")
                require(list(relocs(".data."+slot)) == [(0, 1, 0, "rust_eh_personality")], "personality")
                ro = ".rodata." + sym.name
                require(elf.get_section_by_name(ro).data() == bytes(32 if cfg=="extra_case" else 28), "table size")
                results.append((func, eh[pos:pos+32], fde, elf.get_section_by_name(lsda).data(), list(relocs(ro))))
    result, = results
    helpers = {name: definitions[name] for _, kind, _, name in result[0][2]
               if kind == 4 and name != "_Unwind_Resume"}
    return result, helpers


def prepare(d, delta):
    probe = d/"probe"
    shutil.copytree(HERE/"probe", probe)
    base = probe/"base/src/lib.rs"
    base.write_text(base.read_text().replace("../../../../", str(HERE.parent)+"/"))
    src = probe/"exch/src/lib.rs"
    src.write_text(src.read_text().replace("DELTA: usize = 0", f"DELTA: usize = {delta}"))
    return probe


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
        pads = [1170, 1160] if size == 1197 else [1186, 1176]
        require(len(lsda) == 28 and [r[2] for r in calls if r[2]] == pads, "landing pads")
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
    base = CASES[addr][0]
    count = 8 if CASES[addr][2] == "extra_case" else 7
    p = im.offset(base)
    target = im.blob[p:p+4*count]

    def valid(data, fields):
        if len(fields) != count:
            return False
        buf = bytearray(4*count)
        for i, (off, kind, add, sym) in enumerate(fields):
            if (off, kind, sym) != (i*4, 2, ".text."+name) or not 0 <= add-off < im.exact_fde(addr)[1]-addr:
                return False
            struct.pack_into("<i", buf, off, addr+add-base-off)
        return buf == data

    require(valid(target, ops), "jump table")
    for i in range(4*count):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "table corruption")
    for i, (o, k, a, s) in enumerate(ops):
        for changed in [(o, k, a, "wrong"), (o, k, a+1, s)]:
            require(not valid(target, ops[:i]+[changed]+ops[i+1:]), "table relocation mutation")
    entries = [base+d for d in struct.unpack(f"<{count}i", target)]
    print(hex(base), "cases", [hex(x) for x in entries])
    return dict(address=base, operands=ops, target=target.hex(), entries=entries)


def compare(im, rows, addr, result):
    table, delta, cfg, parent, site = CASES[addr]
    (func, cie, fde, lsda, jumps), helpers = result
    name, body, ops = func
    p = im.offset(site)
    require(im.blob[p] == 0xe8 and site+5+struct.unpack_from("<i", im.blob, p+1)[0] == addr
            and im.fde(site) == im.exact_fde(parent), "direct caller")
    release = cfg == "release_record"
    node = (4, "exch..Node$GT$", 0x277fc00 if release else 0x2437740)
    tail = (4, "exch..Event$GT$", 0x27815f0 if release else 0x24388c0)
    opt = (4, "option..Option$LT$", 0x2783a50 if release else 0x243a3f0)
    tree = (4, "10dying_next17", 0x24432e0)
    elem = (4, "exch..Owned$LT$T", 0x23007c0 if delta else 0x23023a0)
    if cfg == "extra_case":
        frees = [0x5b, 0x89, 0xad, 0xf4, 0x180, 0x1ae, 0x1d2, 0x32a, 0x3a9, 0x3e6, 0x482]
        calls = [(0x134, *elem), (0x243, *node), (0x277, *tail), (0x36c, *node),
                 (0x3cb, *tree), (0x3f7, *tree), (0x4a1, *opt), (0x4a9, *event.RESUME)]
    else:
        frees = [0xb4, 0xe2, 0x106, 0x14d, 0x24f, 0x27d, 0x2a1, 0x339, 0x3b9, 0x3f6, 0x492]
        calls = [(0x76, *node), (0x194, *elem), (0x22b, *tail), (0x37c, *node),
                 (0x3db, *tree), (0x407, *tree), (0x4b1, *opt), (0x4b9, *event.RESUME)]
    fields = [(46, 2, ".rodata."+name, table)] + sorted(calls + [(o, *FREE) for o in frees])
    rec = event.check(im, addr, {addr: func}, rows, {addr: fields})
    rec["jump_table"] = jump_table(im, addr, name, jumps)
    row, = [r for r in rows if r["start"] == addr]
    rec["frames"] = frames(im, row, cie, fde, lsda)
    rec["caller"] = dict(bounds=im.fde(site), site=site, context=im.blob[p-20:p+8].hex())
    rec["cfg"] = cfg
    rec["delta"] = delta
    # Retain the complete negative results for helper bodies from this build.
    gaps = {}
    for (o, kind, _, sym), (_, _, _, dest) in zip(ops, fields, strict=True):
        if kind != 4 or sym == "_Unwind_Resume":
            continue
        raw = helpers[sym]
        _, end = im.exact_fde(dest)
        pos = im.offset(dest)
        target = im.blob[pos:pos+end-dest]
        gap = dict(symbol=sym, source=raw.hex(), target=target.hex(),
                   raw_diff=sum(a != b for a,b in zip(raw, target)) if len(raw) == len(target) else None)
        require(gaps.setdefault(dest, gap) == gap, "helper consistency")
    require(len(gaps) == 5, "helper count")
    rec["helpers"] = gaps
    print("helpers (address, object, target, raw differences if aligned)",
          [(hex(a), len(g["source"])//2, len(g["target"])//2, g["raw_diff"]) for a,g in gaps.items()])
    return rec


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    rows = c.eh_frame_records(im.blob)[1]
    rel = im.relative()
    slots = {0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0}
    require(all(rel[a] == value for a, value in slots.items()), "relative slots")
    bodies, records, code = bytearray(), [], {}
    for addr, (_, delta, cfg, _, _) in CASES.items():
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            probe = prepare(d, delta)
            result = build(d/"a", probe, cfg)
            require(result == build(d/"b", probe, cfg), "two builds")
        print(hex(addr), "two clean builds agree", cfg or "drop", delta)
        rec = compare(im, rows, addr, result)
        rec["source_offset"] = len(bodies)
        code[addr] = result[0][0][1]
        bodies.extend(code[addr])
        records.append(rec)
    controls = []
    for a, b in [(0x242b530,0x2429fd0), (0x282bee0,0x282c3a0), (0x2429210,0x282c3a0)]:
        diff = [i for i,(x,y) in enumerate(zip(code[a], code[b], strict=True)) if x != y]
        print("control", hex(a), hex(b), diff)
        require(len(diff) == (2 if a == 0x2429210 else 22), "route/argument control")
        controls.append((a,b,diff))
    doc = dict(target_sha256=c.TARGET, records=records, slots=slots, controls=controls,
               independent_helpers=linked(im, records))
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.save:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive " + path.name)


def linked(im, records):
    """Place independent helper objects, retaining the primary build's mismatches."""
    expected = {addr for rec in records for addr in rec["helpers"]}
    placements = {}
    for slug, routes in [
        ("event-append", {0x24388c0: (0x24388c0, 0x27815f0)}),
        ("record-pair", {0x23023a0: (0x23023a0,), 0x23007c0: (0x23007c0,), 0x24432e0: (0x24432e0,)}),
        ("flush-cleanup", {0x2437740: (0x2437740, 0x277fc00), 0x243a3f0: (0x243a3f0, 0x2783a50)}),
    ]:
        directory = HERE.parent/("RE-010-i3919-exchange-"+slug)
        source = json.loads((directory/"census.json").read_text())
        require(source["target_sha256"] == c.TARGET, "helper target")
        for start, addresses in routes.items():
            if slug == "flush-cleanup":
                item = source["controls"][str(start)]
                row, body = item["record"], bytes.fromhex(item["source"])
            elif start == 0x24432e0:
                row = source["cursor_two_cgus"]
                body = bytes.fromhex(row["source"])
            else:
                row, = [r for r in source["records"] if r["start"] == start]
                pos = row["source_offset"]
                body = (directory/"bodies.bin").read_bytes()[pos:pos+row["end"]-start]
            require(row["start"] == start and c.digest(body) == row["source_body_sha256"], "helper hash")
            for addr in addresses:
                require(im.exact_fde(addr) == (addr, addr+len(body)), "helper extent")
                p = im.offset(addr)
                target = im.blob[p:p+len(body)]
                placed = bytearray(body)
                for (o, k, a, sym), (off, kind, role, dest) in zip(row["operands"], row["destinations"], strict=True):
                    require((o,k,a) == (off,kind,-4) and role in sym and placed[o:o+4] == bytes(4), "helper operand")
                    struct.pack_into("<i", placed, o, dest-addr-o-4)
                require(placed == target, "helper placement "+hex(addr))
                placements[addr] = dict(packet=slug, original=start, size=len(body), source=c.digest(body),
                                        target=c.digest(target), destinations=row["destinations"])
                print("independent", slug, hex(start), "->", hex(addr), len(body))
    require(placements.keys() == expected, "all five direct helper roles")
    return placements


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        form = "release by value" if row["cfg"] == "release_record" else "drop in place"
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), component="exchange", dependency="rust-core",
            target="node115", start=start, end=row["end"],
            label=f"Exchange record {form}, {len(row['jump_table']['entries'])} table entries, {648-2*row['delta']} B element",
            source=dict(path=path, encoding="binary", offset=row["source_offset"], length=row["end"]-start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 exchange record drop glue and inlined drop in a consuming function",
            boundary_basis=f"Complete #115 FDE, STT_FUNC, E8 at {row['caller']['site']:#x} and table",
            target_body_sha256=row["target_body_sha256"], evidence=evidence,
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
