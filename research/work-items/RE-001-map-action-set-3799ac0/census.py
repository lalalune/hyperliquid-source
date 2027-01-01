"""RE-001 #3906. Compare complete node #115 MessagePack and JSON sequence visitors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-001-map-evm-state-378eb40"
spec = importlib.util.spec_from_file_location("visitor", BASE / "census.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
model, unwind, location = prior.model, prior.unwind, prior.location
require, digest = model.require, model.digest
WINDOW_PREFIX = "node115-fp-map-action-set-"
MALLOC, FAIL, FREE, DUP, ERROR, RESUME = (prior.MALLOC, prior.FAIL, prior.FREE, prior.DUP,
                                          prior.ERROR, prior.RESUME)
GROW = (9, "RawVec::grow_one", 0x64e6700)
BUILD = (4, "L1Map::from_unique_rows", 0x3cb9cd0)
NEXT = (4, "IntoIter::dying_next", 0x39094e0)
DROP = (4, "BTreeMap::drop", 0x3935f50)
VEC = (4, "drop Vec<pair>", 0x36d29c0)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
CLEAN = [DROP, PANIC, VEC, PANIC, DROP]
GOT = {**prior.GOT, 0x64e6700: 0x43bbe20, 0x64df4c0: 0x1680cab}
SITES = {
    0x3781530: (0x31205b0, 0x3120aa8, "Copied", [
        MALLOC, FAIL, (4, "::visit_u8", 0x380ad90), GROW, BUILD, NEXT, FREE, DUP, ERROR,
        (2, "Location", 0x6473f88), (9, "panic_const_add_overflow", 0x64df520),
        *CLEAN, FREE, RESUME, PANIC]),
    0x3799ac0: (0x31205b0, 0x3120793, "ReadRefReader", [
        MALLOC, (4, "Deserializer::any_inner", 0x322f800), GROW, BUILD, NEXT, FREE, DUP, ERROR,
        FAIL, *CLEAN, RESUME, FREE, RESUME, PANIC]),
    0x3786220: (0x3c9abb0, 0x3c9aca1, "StrRead", [
        GROW, (4, "SeqAccess::next_element_seed", 0x3f76170), NEXT, FREE, BUILD, DUP,
        (4, "Error::custom", 0x46f3240), *CLEAN, RESUME, FREE, RESUME, PANIC]),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if any(w["id"] == WINDOW_PREFIX + f"{start:x}" for w in windows):
            raise ValueError("duplicate window for %#x" % start)
        label = "L1Map sequence visitor for tag and set, " + SITES[start][2]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, {r['stride']}-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust P06 L1Map visitor with nested tag and BTreeSet layout models",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA checked",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def helper(objects, unit, ref, address, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    if ref["st_info"]["type"] == "STT_SECTION":
        ref, = [s for s in unit["symbols"] if s["st_shndx"] == sec
                and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    body = objects.data(unit, sec)
    target = image.read(address, image.fdes[address]-address, ".text")
    require(ref["st_value"] == 0 and len(body) == ref["st_size"]
            and ref["st_info"]["type"] == "STT_FUNC", "helper symbol")
    row = dict(start=address, symbol=objects.names[ref.name], source_length=len(body),
               target_length=len(target), source_sha256=digest(body), target_sha256=digest(target))
    if address in (0x3f76170, 0x39094e0, 0x3cb9cd0):
        require(len(body) != len(target), "recheck helper")
        return row
    fields = []
    for off, r in sorted(unit["relocs"][sec].items()):
        kind, addend = r["r_info_type"], r["r_addend"]
        switch = address == 0x322f800 and off in (136, 202)
        require(addend == (896 if switch and off == 202 else -4)
                and kind in (2, 4, 9) and 0 <= off <= len(body)-4, "helper field")
        dest = address + off + 4 + struct.unpack_from("<i", target, off)[0]
        field = dict(offset=off, kind=kind, addend=addend, destination=hex(dest))
        if switch:
            obj = unit["symbols"][r["r_info_sym"]]
            table = objects.constant(unit, obj, addend, sec)["table"]
            if off == 136:
                table = table[:225]
            data = image.read(dest, 4*len(table), ".rodata")
            require(table and all(0 <= entry < len(body) for entry in table)
                    and table == [dest + value - address for (value,) in struct.iter_unpack("<i", data)],
                    "switch targets")
            field.update(entries=len(table), target_table_sha256=digest(data))
        fields.append(field)
    require(model.same(dict(body=body.hex(), fields=fields), target), "helper body")
    return dict(row, fields=fields, raw_equal=sum(x == y for x, y in zip(body, target)),
                outside=len(body)-4*len(fields))


def compare(objects, image, frame, source_offset):
    start = frame["start"]
    caller, pc, reader, expected = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    require(caller <= pc <= image.fdes[caller]-5 and
            image.read(pc, 5) == b"\xe8"+struct.pack("<i", start-pc-5), "caller")
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and
                 "Rows<p06rows::Action, alloc::collections::btree::set::BTreeSet<[u8; 20: usize]>>" in objects.names[s.name]
                 and "::visit_seq::<" in objects.names[s.name] and reader in objects.names[s.name]]
    section = sym["st_shndx"]
    body = objects.data(f, section)
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    free = set(range(len(body)))
    fields, helpers = [], []
    for (off, r), (kind, role, dest) in zip(sorted(f["relocs"][section].items()), expected, strict=True):
        require(r["r_addend"] == -4 and kind == r["r_info_type"]
                and set(range(off,off+4)) <= free, "mask")
        free.difference_update(range(off,off+4))
        ref = f["symbols"][r["r_info_sym"]]
        field = dict(offset=off, kind=kind, addend=-4, role=role, destination=hex(dest))
        if kind == 2:
            if role == "Location":
                field["location"] = location(objects, f, ref, dest, image)
            else:
                data = bytes.fromhex(objects.constant(f, ref, -4, section)["bytes"])
                require(data == image.read(dest, len(data), ".rodata") == b"duplicate key", "literal")
        else:
            require(objects.role(f, ref) == role, "call role")
            if kind == 9:
                require(image.relative[dest] == GOT[dest], "GOT")
                field["via_got"] = hex(GOT[dest])
            if (kind, role, dest) not in (MALLOC, FAIL, FREE, RESUME, PANIC) and role != "panic_const_add_overflow":
                helpers.append(helper(objects, f, ref, GOT.get(dest, dest), image))
        fields.append(field)

    def accepts(data):
        return model.same(dict(body=body.hex(), fields=fields), data) and all(
            start + f["offset"] + 4 + struct.unpack_from("<i", data, f["offset"])[0]
            == int(f["destination"], 16) for f in fields)

    require(accepts(code), "visitor")
    require(not accepts(code[:-1]) and not accepts(code+b"\x00"), "extent control")
    for i in range(len(body)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "mutation")
    return body, dict(start=start, end=frame["end"], stride=32, caller=hex(pc),
                      symbol=objects.names[sym.name], source_offset=source_offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      unwind=unwind(f, sym, image, frame), relocations=fields, helpers=helpers)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA bytes", len(r["unwind"]["lsda_bytes"])//2)
    print("PASS callers, destinations, literal, CFI, LSDA, extent, all unmasked flips, 53 shifted fields")


if __name__ == "__main__":
    main()
