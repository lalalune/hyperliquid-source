"""Compare the #115 settlement key insertion and follow all three local references."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-alloc-settlement-insert-"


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
ROOT, ORDER, DROP, VACANT = 0x3900910, 0x35c1e70, 0x38fb690, 0x370c840
TWIN, COPY, RECURSE = 0x243cdd0, 0x64df508, 0x34c4f80
ENTRY = "<alloc::collections::btree::map::entry::VacantEntry<state::Item, ()>>::insert_entry"
NODE = "alloc::collections::btree::node"
MARKER = NODE + "::marker"
trees.SYMBOLS.update({ROOT: f"<{trees.BT}<state::Item, ()>>::insert", VACANT: ENTRY,
                      ORDER: "<state::Item as core::cmp::Ord>::cmp",
                      DROP: "core::ptr::drop_in_place::<state::Item>"})
trees.BINDINGS[ROOT] = [ORDER, DROP, VACANT]
ring.NAMES.update(trees.SYMBOLS)
ring.CALLS = {ORDER: [ring.CMP]*6, DROP: [trees.D]*6}
bulk.SYMBOLS.update(trees.SYMBOLS)
bulk.SYMBOLS.update({
    COPY: "memcpy", 0x34ad810: trees.SYMBOLS[DROP], 0x36dec40: trees.SYMBOLS[DROP],
    RECURSE: (f"<{NODE}::Handle<{NODE}::NodeRef<{MARKER}::Mut, state::Item, (), {MARKER}::Leaf>, "
              f"{MARKER}::Edge>>::insert_recursing::<alloc::alloc::Global, {ENTRY}::{{closure#0}}>")})
bulk.HELPERS[VACANT] = [COPY, RECURSE, trees.M, COPY, COPY, trees.A, trees.INDEX, 0x6465080, trees.P,
                        0x34ad810, trees.R, trees.C, 0x36dec40, trees.R]


def check_imports(image):
    ring.check_imports(image)
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.dyn")
    rel, = [r for r in table.iter_relocations() if r["r_offset"] == COPY]
    require(rel["r_info_type"] == 6 and not rel["r_addend"] and
            elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy", "copy")


def context(image):
    sites = []
    for owner, pc in [(0x2fcf2d0, 0x2fcf38a), (0x30a2210, 0x30a2621), (0x3969fe0, 0x396a104),
                      (0x396a790, 0x396a8c8), (0x3fc91d0, 0x3fc933a)]:
        raw = image.read(pc-13, 18, ".text")
        require(owner <= pc-13 and pc+5 <= image.fdes[owner] and
                raw[-5:] == b"\xe8"+struct.pack("<i", ROOT-pc-5), "caller")
        sites.append(dict(owner=hex(owner), end=hex(image.fdes[owner]), site=hex(pc), raw=raw.hex()))
    return sites


def inspect(directory, image, frames):
    objects = model.Objects(directory / "imported" / "objects")
    body, row = trees.compare(objects, image, frames[ROOT])
    unit, sym = trees.function(objects, row["symbol"])
    row["callers"] = context(image)
    row["helpers"] = {}
    for field in row["relocations"]:
        dest = int(field["destination"], 16)
        rel = unit["relocs"][sym["st_shndx"]][field["offset"]]
        child = ring.resolve(objects, unit, unit["symbols"][rel["r_info_sym"]])
        if dest != VACANT:
            record = ring.compare(objects, image, frames, dest, child, {})
        else:
            require(child == trees.function(objects, ENTRY), "vacant definition")
            record = bulk.helper(objects, image, frames[VACANT])
            for f in record["fields"]:
                target = int(f["destination"], 16)
                kind = 9 if target == COPY or target in bulk.GOT else 4 if target in bulk.SYMBOLS else 2
                require(f["type"] == kind, "vacant operand")
                if target == 0x6465080:
                    owner, symbol = child
                    r = owner["relocs"][symbol["st_shndx"]][f["offset"]]
                    f.update(trees.data_ref(objects, owner, owner["symbols"][r["r_info_sym"]], target, image))
        row["helpers"][hex(dest)] = record

    twin = image.read(TWIN, image.fdes[TWIN]-TWIN, ".text")
    require(model.same(dict(body=body.hex(), fields=row["relocations"]), twin), "twin body")
    for f, expected in zip(row["relocations"], [0x1d69e10, 0x2438e70, 0x26d6250], strict=True):
        off = f["offset"]
        require(TWIN+off+4+struct.unpack_from("<i", twin, off)[0] == expected != int(f["destination"], 16),
                "distinct twin edges")
    row["twin"] = dict(start=TWIN, raw=twin.hex(), registered_here=False)
    other = model.Objects(directory / "default" / "objects")
    f, s = trees.function(other, row["symbol"])
    control = other.data(f, s["st_shndx"])
    require(len(control) == s["st_size"] == 502 and control.startswith(body), "default extent")
    extra = {}
    for off in (0x1ea, 0x1f2):
        rel = f["relocs"][s["st_shndx"]][off]
        ref = f["symbols"][rel["r_info_sym"]]
        name = other.names[other.name(f, ref)]
        require(rel["r_info_type"] == 4 and rel["r_addend"] == -4 and
                name == trees.SYMBOLS[DROP if off == 0x1ea else trees.R], "control cleanup")
        extra[hex(off)] = name
    row["control"] = dict(length=len(control), source=control.hex(), tail=extra)
    return body, [row]


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    seen = set()
    for i, row in enumerate(records):
        start = row["start"]
        # An inverted extent produced a negative source length and a
        # repeated start produced two windows with the same id; both
        # were written into the delta as if they were valid windows.
        require(row["end"] > start and start not in seen, "window extent")
        seen.add(start)
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-alloc", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 alloc BTreeMap insert, representative 152-byte settlement key",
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
    check_imports(image)
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1]
              if f["start"] in (ROOT, ORDER, DROP, VACANT)}
    bodies, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (bodies, rows), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(bodies))
    for row in rows:
        for r in [row, *row["helpers"].values()]:
            size = r["end"]-r["start"]
            print(hex(r["start"]), hex(r["end"]), end=" ")
            if "unwind" in r:
                print("FDE", hex(r["unwind"]["fde"]), "raw", r["raw_equal"], "/", size, "outside", r["outside"])
            else:
                print("miss", r["object_length"], "vs", size, "unmasked differences", r["differences"])
    print("PASS callers, imports, operands, CFI, LSDA, flips, shifts, lengths, twin edges, Rust control")


if __name__ == "__main__":
    main()
