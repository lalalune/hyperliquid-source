"""RE-001 #3906. Two market user map destructors. See README for comparison scope."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "visitor", HERE.parents[2] / "research/work-items/RE-001-map-evm-state-378eb40/census.py")
visitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitor)
model, require, digest = visitor.model, visitor.require, visitor.digest
WINDOW_PREFIX = "node115-core-market-rows-"
DROP = "core::ptr::drop_in_place::<"
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}

SITES = {}
PARENTS = {}
SUPPORT = {}
TREE = "alloc::collections::btree::map::"
RING = "alloc::collections::vec_deque::VecDeque"
TRAIT = " as core::ops::drop::Drop>::drop"
WALK = 0x39089d0
for start, parent, marker, ring, value, guard, cell, item, dropper in [
    (0x38ee570, 0x38ff0f0, "First", 0x458e360, 0x38fde50, 0x38f3fb0, 0x38ef560, 0x452c1b0, 0x4531e40),
    (0x38ee690, 0x38eb770, "Second", 0x4591100, 0x38fdec0, 0x38f4010, 0x38ef6f0, 0x452c260, 0x4531eb0),
]:
    PARENTS[start] = parent
    value_type = f"state::Value<state::{marker}>"
    row = "[u8; 20: usize], " + value_type
    next_item = (4, f"<{TREE}IntoIter<{row}>>::dying_next", WALK)
    fields = (4, "<" + value_type + TRAIT, value)
    deque = (4, f"<{RING}<({row})>" + TRAIT, ring)
    cleanup = (4, DROP + f"<{TREE}IntoIter<_, _, _>" + TRAIT +
               f"::DropGuard<{row}, alloc::alloc::Global>>", guard)
    SITES[start] = (DROP + f"state::l1_map::L1Map<{row}>>",
                    [deque, FREE, next_item, fields, next_item, FREE, RESUME, cleanup, RESUME, PANIC])
    SUPPORT[guard] = ("rows", cleanup[1], [next_item, fields, next_item])
    inner = (4, DROP + f"state::l1_map::L1Map<u64, state::Cell<state::{marker}>>>", cell)
    SUPPORT[value] = ("fields", fields[1], [
        (4, f"<{TREE}BTreeMap<u64, ()>" + TRAIT, 0x392f8e0), FREE, inner, FREE, inner, RESUME, PANIC])
    pair = "(" + row.replace("::Value", "::Fields") + ")"
    entry = (4, DROP + pair + ">", item)
    tail = (4, DROP + f"<{RING}<_, _>" + TRAIT + f"::Dropper<{pair}>>", dropper)
    SUPPORT[ring] = ("direct", deque[1].replace("::Value", "::Fields"),
                     [entry, entry, entry, PANIC, entry, tail, RESUME, PANIC, PANIC])


def context(image, start):
    parent = PARENTS[start]
    require(image.fdes[parent] == parent+760, "parent extent")
    calls = {}
    for off, op in ((0x1f0, 0xe9), (0x2de, 0xe8)):
        pc = parent+off
        raw = image.read(pc, 5, ".text")
        require(raw == bytes([op])+struct.pack("<i", start-pc-5), "parent destination")
        calls[hex(pc)] = raw.hex()
    require(image.read(parent+0x2d4, 10, ".text") == bytes.fromhex("4881c3e80000004889df"), "map offset")
    return dict(parent=hex(parent), end=hex(parent+760), calls=calls)


def function(objects, name):
    found, = [(f, s) for f in objects.files for s in f["symbols"]
              if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and objects.names[s.name] == name]
    return found


def support(objects, image, dest):
    variant, symbol, expected = SUPPORT[dest]
    unit, sym = function(objects, symbol)
    result = visitor.helper(objects, unit, sym, dest, image)
    for field, (kind, name, target) in zip(result["fields"], expected, strict=True):
        require((field["kind"], field["destination"]) == (kind, hex(target)), "child referent")
        rel = unit["relocs"][sym["st_shndx"]][field["offset"]]
        child = unit["symbols"][rel["r_info_sym"]]
        actual = objects.names[objects.name(unit, child)]
        if actual != name:
            require(target == WALK and actual == name.replace("::Second", "::First"), "child symbol")
            first, a = function(objects, actual)
            second, b = function(objects, name)
            require(first is second and a["st_shndx"] == b["st_shndx"] and
                    a["st_value"] == b["st_value"] == 0 and a["st_size"] == b["st_size"] == 938,
                    "coalesced iterator")
            field["alias"] = name
        field["symbol"] = actual
    return dict(result, build=variant, source=objects.data(unit, sym["st_shndx"]).hex())


def helper(objects, unit, ref, dest, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    aliases = [s for s in unit["symbols"] if s["st_shndx"] == sec and
            s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    if dest == WALK:
        require(len(aliases) == 2 and all(s["st_size"] == 938 and s["st_value"] == 0 for s in aliases),
                "iterator aliases")
        sym, = [s for s in aliases if s.name == ref.name]
    else:
        sym, = aliases
    body = objects.data(unit, sec)
    target = image.read(dest, image.fdes[dest]-dest, ".text")
    require(sym["st_value"] == 0 and len(body) == sym["st_size"], "helper extent")
    record = dict(symbol=objects.names[sym.name], source=body.hex(), raw_target=target.hex(),
                  object_length=len(body), start=dest, end=image.fdes[dest])
    if dest == WALK:
        offsets = sorted(unit["relocs"][sec])
        mask = {i for off in offsets for i in range(off, off+4)}
        differences = [i for i, (a, b) in enumerate(zip(body, target)) if i not in mask and a != b]
        require(len(body) == len(target) == 938 and len(differences) == 771, "iterator miss")
        return dict(record, offsets=offsets, differences=differences)
    build = SUPPORT[dest][0]
    require(len(body) == {"rows": 95, "fields": 202, "direct": 278}[build], "helper length")
    require((len(body) == len(target)) == (build == "rows"), "helper status")
    return record


def build_delta(records, bodies_sha, census_sha):
    _spans=sorted((r.get('source_offset',0),r.get('source_offset',0)+r['end']-r['start']) for r in records)
    if any(_spans[i][0] < _spans[i-1][1] for i in range(1,len(_spans))):
        raise ValueError('overlapping source ranges')
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop glue, representative L1Map user rows",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def unwind(unit, sym, image, frame):
    section = unit["elf"].get_section_by_name
    rels = {r["r_offset"]: r for r in section(".rela.eh_frame").iter_relocations()}
    at, = [i for i, r in rels.items() if unit["symbols"][r["r_info_sym"]]["st_shndx"] == sym["st_shndx"]]
    data = section(".eh_frame").data()
    n = 4 + struct.unpack_from("<I", data, at-8)[0]
    src = data[at-8:at-8+n]
    size = 4 + struct.unpack("<I", image.read(frame["fde"], 4, ".eh_frame"))[0]
    dst = image.read(frame["fde"], size, ".eh_frame")
    extra = n-size
    print(hex(frame["start"]), "object and ELF FDE lengths", n, size)
    require(extra == 0 and len(src) == n, "FDE lengths")
    require(src[12:17] == dst[12:17] == struct.pack("<IB", sym["st_size"], 4), "range and augmentation")
    require(src[21:] == dst[21:] + bytes(extra), "CFI and trailing DW_CFA_nop")
    lsda = section(".gcc_except_table." + sym.name)
    require(not section(".rela" + lsda.name) and lsda.data() ==
            image.read(frame["lsda"], len(lsda.data()), ".gcc_except_table"), "LSDA")
    for pos, target in [(at, sym["st_shndx"]), (at+9, unit["elf"].get_section_index(lsda.name))]:
        rel = rels[pos]
        require(rel["r_info_type"] == 2 and rel["r_addend"] == 0 and
                unit["symbols"][rel["r_info_sym"]]["st_shndx"] == target, "FDE relocation")
    return dict(frame, object_fde=src.hex(), target_fde=dst.hex(),
                extra_object_nops=extra, lsda_bytes=lsda.data().hex())


def compare(objects, image, frame, offset):
    start, end = frame["start"], frame["end"]
    symbol, expected = SITES[start]
    (unit, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and objects.names[s.name] == symbol]
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    code = image.read(start, end-start, ".text")
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    fields, helpers = [], {}
    free = set(range(len(body)))
    for (off, r), (kind, name, dest) in zip(sorted(unit["relocs"][sec].items()), expected, strict=True):
        ref = unit["symbols"][r["r_info_sym"]]
        require((objects.names[objects.name(unit, ref)] == name) and
                (r["r_info_type"], r["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 9:
            require(image.relative[dest] == GOT[dest], "GOT binding")
            field["via_got"] = hex(GOT[dest])
        elif name == "_Unwind_Resume":
            elf = ELFFile(io.BytesIO(image.data))
            plt = elf.get_section_by_name(".plt")
            pos = dest-plt["sh_addr"]
            require(plt.data()[pos:pos+6] == b"\xff\x25"+struct.pack("<i", 0x64ee178-dest-6), "PLT")
            rel = elf.get_section_by_name(".rela.plt")
            entry, = [e for e in rel.iter_relocations() if e["r_offset"] == 0x64ee178]
            require(entry["r_info_type"] == 7 and
                    elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"]).name == name, "import")
        else:
            h = helper(objects, unit, ref, dest, image)
            require(h["symbol"] == name, "local call binding")
            helpers[hex(dest)] = h
        fields.append(field)

    def accepts(data):
        return model.same(dict(body=body.hex(), fields=fields), data) and all(
            start + f["offset"] + 4 + struct.unpack_from("<i", data, f["offset"])[0]
            == int(f["destination"], 16) for f in fields)

    require(accepts(code), "body and destinations")
    require(not accepts(code[:-1]) and not accepts(code+b"\0")
            and not accepts(image.read(start+1, len(body))), "bounds controls")
    for i in range(len(body)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "bit flip")
    other, = [k for k in SITES if k != start]
    swapped = bytearray(code)
    changed = []
    for field, (_, _, dest) in zip(fields, SITES[other][1], strict=True):
        if hex(dest) != field["destination"]:
            off = field["offset"]
            struct.pack_into("<i", swapped, off, dest-start-off-4)
            changed.append(off)
    require(len(changed) == 3 and model.same(dict(body=body.hex(), fields=fields), swapped)
            and not accepts(swapped), "swapped helpers")
    return body, dict(swapped_offsets=changed, start=start, end=end, symbol=symbol, source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), context=context(image, start),
                      unwind=unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)



def linked_iterator(image):
    prior = HERE.parent / "RE-002-node115-wave20-mono-link"
    doc = json.loads((prior / "linked-comparison.json").read_bytes())
    linked = (prior / "linked-code.bin").read_bytes()
    require(doc["target_sha256"] == model.SHA and digest(linked) == doc["linked_sha256"], "linked packet")
    entry, = [r for r in doc["records"] if r["id"] == "node115-w20-sysroot-mono-39089d0"]
    offset, n = entry["offset"], entry["length"]
    code = linked[offset:offset+n]
    require(n == image.fdes[WALK]-WALK == 938 and digest(code) == entry["sha256"]
            and code == image.read(WALK, n, ".text"), "linked iterator")
    return dict(packet=prior.name, id=entry["id"], offset=offset, length=n, sha256=digest(code))


def inspect(directory, image, frames):
    builds = {key: model.Objects(directory / key / "objects")
              for key in ["rows", "fields", "direct", "baseline"]}
    bodies, records, controls = b"", [], {}
    for start in SITES:
        body, row = compare(builds["rows"], image, frames[start], len(bodies))
        for dest, detail in row["helpers"].items():
            address = int(dest, 16)
            if address in SUPPORT:
                detail["comparison"] = support(builds[SUPPORT[address][0]], image, address)
        unit, sym = function(builds["baseline"], row["symbol"])
        wrong = builds["baseline"].data(unit, sym["st_shndx"])
        require(len(wrong) == sym["st_size"] == 102, "default threshold control")
        controls[hex(start)] = dict(length=len(wrong), source=wrong.hex())
        bodies += body
        records.append(row)
    require(bodies[:284] == bodies[284:] and records[0]["symbol"] != records[1]["symbol"], "pair")
    return bodies, records, controls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows, control = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows, control), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows, control=control, linked_iterator=linked_iterator(image))
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    print("default threshold", {k: v["length"] for k, v in control.items()})
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
        for address, h in r["helpers"].items():
            print(address, "rows", h["object_length"], "target", h["end"]-h["start"], end=" ")
            if "comparison" in h:
                other = h["comparison"]
                print(other["build"], "raw", other["raw_equal"], "outside", other["outside"])
            else:
                print("unmasked differences", len(h["differences"]))
    print("prior linked iterator", doc["linked_iterator"])
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
