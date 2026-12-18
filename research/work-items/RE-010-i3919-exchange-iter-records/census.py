"""RE-010 #3919. Does one record layout also account for both iterator drops?"""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-010-i3919-exchange-flush-records"
spec = spec_from_file_location("flush", PREV / "census.py")
flush = module_from_spec(spec)
spec.loader.exec_module(flush)
c, event, require = flush.c, flush.event, flush.require
WINDOW_PREFIX = "node115-i3919-iter-records-"
# Address, jump table, width reduction per side, iterator drop, flusher, cleanup call.
CASES = {
    0x2777790: (0x5f57a8, 0, 0x2824790, 0x241a3c0, 0x241b038),
    0x2776340: (0x5f5788, 8, 0x2822f50, 0x2419810, 0x241a35a),
}



def specialized(probe):
    # Model the signed release guard of the array elements separately
    # from the inline pairs. Reuse the checked MIT layouts directly.
    src = probe/"exch/src/lib.rs"
    source = src.read_text().replace("Many(Vec<Owned<Entry>>)", "Many(Vec<Owned<VectorItem>>)")
    pair = (HERE.parent/"RE-010-i3919-exchange-record-pair/probe/exch/src/lib.rs").read_text()
    item = pair[pair.index("#[repr(u32)]"):pair.index("#[unsafe(no_mangle)]")]
    for old,new in [("Kind","State"), ("Slot","Signed"), ("Half","Part"), ("Entry","VectorItem"),
                    ("MaybeUninit","std::mem::MaybeUninit")]:
        item = item.replace(old,new)
    # Keep event ownership explicit to test the 238-byte event destructor.
    append = (event.HERE/"probe/exch/src/lib.rs").read_text()
    variants = append[append.index("pub enum Event"):append.index("#[repr(u64)]")].replace("<Row>", "<Row7>")
    src.write_text(source[:source.index("pub enum Event")] + variants +
                   source[source.index("#[repr(u64)]\npub enum Flag"):] + item +
                   append[append.index("// SAFETY:"):])


def helper_operands(directory, helpers):
    """Read the relocation records from the same object set as the parent."""
    found = {}
    for obj in sorted((directory/"release/deps").glob("exch.exch.*rcgu.o")):
        with obj.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] not in (175,238,30):
                    continue
                sec = elf.get_section(sym["st_shndx"])
                key = sym.name if sym.name in helpers else sec.name
                if key not in helpers:
                    continue
                require(key not in found and sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                        and sec.data() == helpers[key], "helper extent")
                found[key] = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                               table.get_symbol(r["r_info_sym"]).name)
                              for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations()]
    require(len(found) == 3, "same-build helpers")
    return found


def verify_helpers(records, placed):
    for rec in records:
        hits = []
        for dest, gap in rec["helpers"].items():
            if "operands" not in gap:
                continue
            body = bytes.fromhex(gap["source"])
            ref = placed[dest]
            require(c.digest(body) == ref["source"], "helper object")
            blob = bytearray(body)
            for (off,kind,add,name), (pos,typ,role,addr) in zip(gap["operands"], ref["destinations"], strict=True):
                require((off,kind,add) == (pos,typ,-4) and role in name, "helper relocation")
                struct.pack_into("<i", blob, off, addr-dest-off-4)
            require(blob.hex() == gap["target"], "same-build placement")
            hits.append(hex(dest))
        print(hex(rec["start"]), "same-build helper placements", hits)
        require(len(hits) == 3, "linked helper set")


def build(directory, delta, pinned=True, combined=True):
    directory.mkdir()
    probe = flush.prepare(directory, delta)
    if pinned:
        path = probe / "exch/src/lib.rs"
        source = path.read_text()
        field = "Whole(Entry, [u64; 8])"
        require(source.count(field) == 1, "record source")
        # Vary Unpin for the enum without changing its size or field offsets.
        path.write_text(source.replace(field, "Whole(Entry, [u64; 8], std::marker::PhantomPinned)"))
    if combined:
        specialized(probe)
    record, helpers = flush.build(directory / "target", probe, "extra_case")
    return record, helpers, helper_operands(directory/"target", helpers) if combined else {}


def compare(im, rows, addr, result):
    table, delta, parent, flusher, site = CASES[addr]
    (func, cie, fde, lsda, jumps), helpers, operands = result
    name, body, ops = func
    node = (4, "exch..Node$GT$", 0x277fc00)
    tail = (4, "exch..Event$GT$", 0x27815f0)
    opt = (4, "option..Option$LT$", 0x2783a50)
    tree = (4, "10dying_next17", 0x24432e0)
    elem = (4, "exch..Owned$LT$T", 0x23007c0 if delta else 0x23023a0)
    frees = [0x5b, 0x89, 0xad, 0xf4, 0x181, 0x1af, 0x1d3, 0x32f, 0x3bd, 0x3fa, 0x46c]
    calls = [(0x134, *elem), (0x244, *node), (0x278, *tail), (0x380, *node),
             (0x3df, *tree), (0x407, *tree), (0x4be, *opt), (0x4c6, *event.RESUME)]
    fields = [(46, 2, ".rodata."+name, table)] + sorted(calls + [(o, *flush.FREE) for o in frees])
    rec = family(im, rows, addr, func, fields, jumps)
    flush.CASES[addr] = (table, delta, "extra_case", parent, parent+64)
    rec["jump_table"] = flush.jump_table(im, addr, name, jumps)
    row, = [r for r in rows if r["start"] == addr]
    c.START = addr
    a, b = c.place_unwind(cie, fde, row, 0x64efa28)
    target = c.frame(im.blob, im.offset(row["fde"]), len(body))
    actions = c.decode(lsda)[1]
    for va, data in ((row["lsda"], lsda), (row["cie"], a)):
        pos = im.offset(va)
        require(im.blob[pos:pos+len(data)] == data, "LSDA or CIE")
    require(actions == [[576,8,1199,0], [584,311,0,0], [895,5,1189,0], [900,326,0,0]], "pads")
    print(hex(addr), "CFI", len(a), len(b), len(target), "LSDA", len(lsda), actions)
    require(len(b)-len(target) in (0,4) and b[4:] == target[4:]+bytes(len(b)-len(target)), "FDE")
    rec["frames"] = dict(row=row, cie=cie.hex(), placed_cie=a.hex(), fde=fde.hex(),
                         placed_fde=b.hex(), target=target.hex(), lsda=lsda.hex(), actions=actions)
    rec["delta"] = delta
    rec["caller"] = caller(im, rows, addr, parent, flusher, site, 712-2*delta)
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
        if sym in operands:
            gap["operands"] = operands[sym]
        require(gaps.setdefault(dest, gap) == gap, "helper consistency")
    require(len(gaps) == 5, "helper count")
    rec["helpers"] = gaps
    print("helpers (address, object, target, raw differences if aligned)",
          [(hex(a), len(g["source"])//2, len(g["target"])//2, g["raw_diff"]) for a,g in gaps.items()])
    return rec


def family(im, rows, addr, func, fields, jumps):
    """Check every same-length FDE. Other bindings are controls only."""
    wide = addr == 0x2777790
    twins = {
        0x25f9520 if wide else 0x25f9050:
            (0x5f0bb8 if wide else 0x5f0b98, 0x25f9d30, 0x25fa290, 0x25fa540),
        0x2ddd6e0 if wide else 0x2ddacb0:
            (0x6156d0 if wide else 0x6156b0, 0x2df90b0, 0x2dfdc40, 0x2e022c0),
    }
    _, body, ops = func
    outside = set(range(len(body))) - {o+i for o,*_ in ops for i in range(4)}
    matches = {}
    for row in rows:
        start = row["start"]
        if row["end"] - start == len(body):
            p = im.offset(start)
            if all(im.blob[p+i] == body[i] for i in outside):
                matches[start] = row
    require(matches.keys() == {addr, *twins}, "family census")
    # event.check requires identical bindings across the supplied records.
    # Qualify each distinct binding separately, then retain just one window.
    rec = event.check(im, addr, {addr: func}, [matches[addr]], {addr: fields})
    rec["other_bindings"] = {}
    for dest, (table, node, tail, opt) in twins.items():
        changes = {46: table, 0x244: node, 0x278: tail, 0x380: node, 0x4be: opt}
        alternate = [(o,k,s,changes.get(o,v)) for o,k,s,v in fields]
        check = event.check(im, dest, {dest: func}, [matches[dest]], {dest: alternate})
        pos = im.offset(table)
        raw = im.blob[pos:pos+32]
        require([table+x-dest for x in struct.unpack("<8i", raw)] ==
                [a-o for o,k,a,s in jumps], "alternate table")
        rec["other_bindings"][dest] = dict(changed=changes, table=raw.hex(),
                                            target=check["target_body_sha256"])
    print(hex(addr), "same-size matches", [hex(x) for x in matches], "one selected")
    return rec


def caller(im, rows, addr, parent, flusher, site, stride):
    floor = 0x78 if stride == 712 else 0x30
    normal = 0x241af28 if stride == 712 else 0x241a12d
    for at in (normal, site):
        p = im.offset(at)
        require(im.fde(at) == im.exact_fde(flusher) and
                im.blob[p-5:p+1] == bytes.fromhex("488d7c24")+bytes([floor, 0xe8]) and
                at+5+struct.unpack_from("<i", im.blob, p+1)[0] == parent, "iterator call")
    row, = [r for r in rows if r["start"] == parent]
    p = im.offset(parent)
    code = im.blob[p:p+row["end"]-parent]
    require(len(code) == 194, "iterator FDE")
    pos = im.offset(row["lsda"])
    require(im.blob[pos:pos+3] == bytes.fromhex("ff9b15"), "iterator header")
    raw, actions = c.decode(b"\xff\xff"+im.blob[pos+3:pos+32])
    require(actions == [[64,5,120,0],[133,15,188,1],[148,46,0,0]], "iterator actions")

    def valid(data, width):
        return (data[12:29] == bytes.fromhex("488b7f08488b43184829f848c1e80349bc")
                and int.from_bytes(data[29:37], "little") == pow(width//8, -1, 1 << 64)
                and data[37:44] == bytes.fromhex("4c0fafe049ffc4")
                and all(data[o:o+7] == bytes.fromhex(op)+struct.pack("<I",width) for o,op in
                        [(54,"4c8dbf"), (86,"4869f0"), (133,"4d8daf"), (165,"4869f0")])
                and all(data[o] == 0xe8 and parent+o+5+struct.unpack_from("<i",data,o+1)[0] == addr
                        for o in (64,143)))
    require(valid(code,stride) and not valid(code,1408-stride), "width")
    for off in (29,57,65,89,136,144,168):
        bad = bytearray(code)
        bad[off] ^= 1
        require(not valid(bad,stride), "iterator mutation")
    print(hex(flusher), hex(normal), hex(site), "->", hex(parent), "stride", stride, "->", hex(addr))
    return dict(flusher=im.exact_fde(flusher), sites=[normal,site], site=parent+64,
                cleanup=parent+143, bounds=row, body=code.hex(), stride=stride,
                lsda=im.blob[pos:pos+len(bytes.fromhex(raw))+1].hex(), actions=actions)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    rows = c.eh_frame_records(im.blob)[1]
    rel = im.relative()
    slots = {0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0}
    require(all(rel[k] == v for k,v in slots.items()), "slots")
    prior = json.loads((PREV/"census.json").read_text())
    require(prior["target_sha256"] == c.TARGET, "control digest")
    bodies, records, code = bytearray(), [], []
    for addr, (_, delta, *_) in CASES.items():
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            result = build(d/"a", delta)
            require(result == build(d/"b", delta), "two builds")
            control = build(d/"control", delta, False, False)[0][0]
            simple = build(d/"simple", delta, True, False)
            require(simple[0][0][1] == result[0][0][1], "marker-only body")
            before = {name: raw.hex() for name,raw in simple[1].items() if len(raw) in (185,239)}
            require(len(before) == 2, "unspecialized helper controls")
        print(hex(addr), "two builds agree, delta", delta)
        rec = compare(im, rows, addr, result)
        other, = [x for x in prior["records"] if x["cfg"] == "extra_case" and x["delta"] == delta]
        require(c.digest(control[1]) == other["source_body_sha256"] and
                [list(r) for r in control[2]] == other["operands"] and len(control[1]) == 1197,
                "unmarked control")
        rec["control"] = dict(unspecialized=before, address=other["start"], source=control[1].hex(), operands=control[2])
        print("unmarked", hex(other["start"]), len(control[1]), "vs", rec["end"]-addr)
        rec["source_offset"] = len(bodies)
        code.append(result[0][0][1])
        bodies.extend(code[-1])
        records.append(rec)
    diff = [i for i,(x,y) in enumerate(zip(*code, strict=True)) if x != y]
    print("width control", len(diff), diff)
    require(len(diff) == 22, "width displacement changes")
    # Recheck the preceding packet's independent placements, then select only
    # the helper addresses observed at the iterator sites.
    peers = [dict(helpers={int(k):v for k,v in r["helpers"].items()}) for r in prior["records"]]
    placed = flush.linked(im, peers)
    verify_helpers(records, placed)
    used = {a for r in records for a in r["helpers"]}
    require(len(used) == 6 and used <= placed.keys(), "direct helpers")
    doc = dict(target_sha256=c.TARGET, records=records, slots=slots, width_changes=diff,
               independent_helpers={a:placed[a] for a in sorted(used)})
    for path,data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.save:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive " + path.name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), component="exchange", dependency="rust-core",
            target="node115", start=start, end=row["end"],
            label=f"Exchange iterator record drop, {len(row['jump_table']['entries'])} table entries, {648-2*row['delta']} B element",
            source=dict(path=path, encoding="binary", offset=row["source_offset"], length=row["end"]-start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 exchange iterator record drop glue",
            boundary_basis=f"Complete #115 FDE, STT_FUNC, E8 at {row['caller']['site']:#x} and table",
            target_body_sha256=row["target_body_sha256"], evidence=evidence,
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
