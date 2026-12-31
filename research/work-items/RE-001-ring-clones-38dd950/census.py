"""Check three complete VecDeque cloning call chains and the optional row tree path."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-ring-clones-38dd950-"


def load(packet):
    # Private instances for this packet's symbol and call tables.
    spec = importlib.util.spec_from_file_location("collector", HERE.parent / packet / "census.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ring = load("RE-001-ring-rows-3884c80")
bulk = load("RE-001-precompile-promote-3881700")
model, require, digest = ring.model, ring.require, ring.digest
trees = ring.trees
T, TT, M, MT, O, OT = 0x38dd950, 0x38dda60, 0x38def90, 0x38ddff0, 0x38df380, 0x38df0b0
TREE, DROP, VALUE = 0x391ef70, 0x39386b0, 0x3917e70
SUBTREE, SUBRING = 0x391db10, 0x4584350
MOVE, COPY, OVERFLOW, LOCATION = 0x64df568, 0x64df508, 0x64df520, 0x646e110
RESERVE, ERR, MALLOC, FREE, RESUME = 0x43bd910, ring.ERR, trees.M, trees.D, trees.R
CASES = [
    ("template4", "(state::Id, state::Template)", 0x457ddb0, 0x452fc00, T, TT),
    ("member8", "([u8; 32: usize], state::Value)", 0x457fdc0, 0x452dc10, M, MT),
    ("optional4", "(u8, state::Value)", 0x458a730, 0x45317d0, O, OT),
]
bulk.GOT.update({ERR: 0x141e264, OVERFLOW: 0x1681da0})
bulk.SYMBOLS.update(trees.SYMBOLS)
bulk.SYMBOLS.update({
    MOVE: "memmove", COPY: "memcpy", ERR: "alloc::raw_vec::handle_error",
    OVERFLOW: "core::panicking::panic_const::panic_const_add_overflow",
    RESERVE: "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>",
    VALUE: "<state::Template as core::clone::Clone>::clone",
    SUBTREE: f"{trees.CLONE}<[u8; 20: usize], u64, alloc::alloc::Global>",
    SUBRING: "<alloc::collections::vec_deque::VecDeque<([u8; 20: usize], u64)> as core::clone::Clone>::clone",
    TREE: f"{trees.CLONE}<u8, state::Value, alloc::alloc::Global>",
    DROP: f"core::ptr::drop_in_place::<{trees.BT}<u8, state::Value>>",
})
for _, pair, parent, cleanup, fold, take in CASES:
    deque = f"alloc::collections::vec_deque::VecDeque<{pair}>"
    bulk.SYMBOLS[parent] = f"<{deque} as core::clone::Clone>::clone"
    bulk.SYMBOLS[cleanup] = f"core::ptr::drop_in_place::<{deque}>"
    tail = [cleanup, RESUME]
    bulk.HELPERS[parent] = ([ERR, MALLOC, RESERVE, MOVE, COPY] + [fold]*2 + [take]*2 +
                            [fold]*2 + [ERR] + (tail*2 if fold == O else tail+[trees.C]))
    bulk.HELPERS[fold] = bulk.HELPERS[take] = {
        T: [MALLOC, COPY, VALUE, COPY, LOCATION, OVERFLOW, ERR, FREE, RESUME],
        M: [SUBTREE, SUBRING, 0x646f278, trees.U, LOCATION, OVERFLOW],
        O: [MALLOC, COPY, LOCATION, OVERFLOW, ERR],
    }[fold]
bulk.HELPERS[TREE] = (
    [MALLOC, MALLOC, COPY, MALLOC, MALLOC, MALLOC, COPY] + trees.CAPACITY + trees.EDGE + trees.ALLOC +
    [ERR, ERR, FREE, FREE, FREE, DROP, FREE, DROP, RESUME, trees.C])


def enumerate_location(objects, unit, ref, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec, at = ref["st_shndx"], ref["st_value"]
    raw = objects.data(unit, sec)[at:at+24]
    require(raw == image.read(LOCATION, 24) == struct.pack("<QQII", 0, 91, 141, 17), "Location")
    link = unit["relocs"][sec][at]
    target = unit["symbols"][link["r_info_sym"]]
    if target["st_shndx"] == "SHN_UNDEF":
        unit, target = objects.globals[target.name]
    off = target["st_value"]+link["r_addend"]
    path = objects.data(unit, target["st_shndx"])[off:off+91]
    require(link["r_info_type"] == 1 and path == image.read(image.relative[LOCATION], 91)
            and path.endswith(b"/iter/adapters/enumerate.rs"), "path")
    return dict(path=path.decode(), line=141, column=17)


def compare(objects, image, frames, start):
    row = bulk.helper(objects, image, frames[start])
    row["symbol"] = bulk.SYMBOLS[start]
    unit, sym = trees.function(objects, row["symbol"])
    fields = row.pop("fields")
    body = bytes.fromhex(row["source"])
    code = bytes.fromhex(row.pop("target"))
    for field in fields:
        at = field["offset"]
        dest = int(field["destination"], 16)
        kind = 9 if dest in bulk.GOT or dest in (MOVE, COPY) else 4 if dest in bulk.SYMBOLS else 2
        require(field["type"] == kind, "field kind")
        field["addend"] = -4
        ref = unit["symbols"][unit["relocs"][sym["st_shndx"]][at]["r_info_sym"]]
        if dest in bulk.GOT:
            field["via_got"] = hex(bulk.GOT[dest])
        if dest == LOCATION:
            field.update(enumerate_location(objects, unit, ref, image))
        elif kind == 2:
            field.update(trees.data_ref(objects, unit, ref, dest, image))
        elif dest in (T, TT, M, MT, O, OT, SUBTREE, SUBRING, VALUE):
            require(ring.resolve(objects, unit, ref) == trees.function(objects, bulk.SYMBOLS[dest]), "definition")
    mask = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    require(len(mask) == 4*len(fields), "overlap")

    def accepts(raw):
        return model.same(dict(body=body.hex(), fields=fields), raw) and all(
            start+f["offset"]+4+struct.unpack_from("<i", raw, f["offset"])[0] == int(f["destination"], 16)
            for f in fields)

    require(accepts(code) and not accepts(code[:-1]) and not accepts(code+b"\0")
            and not accepts(image.read(start+1, len(body))), "extent")
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "flip")
    return dict(row, relocations=fields, raw_target=code.hex(), target_body_sha256=digest(code),
                source_body_sha256=digest(body))


def miss(objects, image, start, size):
    name = bulk.SYMBOLS[start]
    unit, sym = trees.function(objects, name)
    body = objects.data(unit, sym["st_shndx"])
    end = image.fdes[start]
    require(sym["st_size"] == len(body) == size != end-start, "negative control")
    return dict(start=start, end=end, object_length=size, symbol=name,
                source=body.hex(), raw_target=image.read(start, end-start, ".text").hex())


def inspect(directory, image, frames):
    rows, bodies = [], b""
    for build, pair, parent, cleanup, fold, take in CASES:
        objects = model.Objects(directory / build / "objects")
        for start, path in [(fold, "map::map_fold<&"), (take, "cloned::clone_try_fold<")]:
            prefix = "<&mut core::iter::adapters::"+path+pair+","
            name, = {n for n in objects.names.values() if n.startswith(prefix) and
                     f"VecDeque<{pair}>>::write_iter<" in n and n.endswith(">>::call_mut")}
            bulk.SYMBOLS[start] = name
        outer = compare(objects, image, frames, parent)
        normal = compare(objects, image, frames, fold)
        limited = compare(objects, image, frames, take)
        helpers = {hex(parent): outer}
        if fold == O:
            helpers[hex(fold)] = normal
        else:
            rows.append(normal)
        if fold == T:
            helpers[hex(VALUE)] = miss(objects, image, VALUE, 870)
        limited["helpers"] = helpers
        rows.append(limited)
        for start, record in [(fold, normal), (take, limited)]:
            record["caller"] = hex(parent)
            sites = [parent+f["offset"]-1 for f in outer["relocations"] if int(f["destination"], 16) == start]
            require(len(sites) == (4 if start == fold else 2) and all(
                image.read(pc, 5) == b"\xe8"+struct.pack("<i", start-pc-5) for pc in sites), "caller sites")
            record["sites"] = list(map(hex, sites))
        if fold == O:
            tree = compare(objects, image, frames, TREE)
            for dest, pc in [(TREE, 0x3d39ba7), (parent, 0x3d39bb3), (TREE, 0x391efa7), (TREE, 0x391f10b)]:
                require(image.read(pc, 5, ".text") == b"\xe8"+struct.pack("<i", dest-pc-5), "caller and recursion")
            require(image.fdes[0x3d39b70] == 0x3d39c09, "storage selector")
            tree["selector"] = image.read(0x3d39b70, 72, ".text").hex()
            tree["control"] = miss(model.Objects(directory / "optional2" / "objects"), image, TREE, 1587)
            tree["helpers"] = {hex(DROP): miss(objects, image, DROP, 937)}
            rows.append(tree)
    for row in rows:
        row.setdefault("helpers", {})
        row["source_offset"] = len(bodies)
        bodies += bytes.fromhex(row.pop("source"))
    return bodies, rows


def check_imports(image):
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.dyn")
    found = {r["r_offset"]: elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name
             for r in table.iter_relocations() if r["r_offset"] in (MOVE, COPY)
             and r["r_info_type"] == 6 and not r["r_addend"]}
    require(found == {MOVE: "memmove", COPY: "memcpy"}, "bulk imports")


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-alloc" if start == TREE else "rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 BTreeMap clone_subtree" if start == TREE else "Rust 1.95.0 core iterator adapter in VecDeque clone",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, applicable LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    ring.check_imports(image)
    check_imports(image)
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1]
              if f["start"] in bulk.HELPERS}
    bodies, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (bodies, rows), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(bodies), flush=True)
    for row in rows:
        for r in [row, *row["helpers"].values()]:
            size = r["end"]-r["start"]
            print(hex(r["start"]), hex(r["end"]), end=" ", flush=True)
            if "unwind" in r:
                print("FDE", hex(r["unwind"]["fde"]), "raw", r["raw_equal"], "/", size, "outside", r["outside"], flush=True)
            else:
                print("miss", r["object_length"], "vs", size, flush=True)
    print("PASS callers, imports, operands, CFI, LSDA, flips, shifts, lengths, self calls, Rust control", flush=True)


if __name__ == "__main__":
    main()
