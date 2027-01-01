"""Check the tagged tree removal and the two removal helpers in the same build."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("bulk", HERE.parent / "RE-001-precompile-promote-3881700/census.py")
bulk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bulk)
trees = bulk.base
model, require, digest = trees.model, trees.require, trees.digest
WINDOW_PREFIX = "node115-alloc-tagged-remove-"
REMOVE, TRACK, LEAF = 0x3902f30, 0x35b9790, 0x35b13f0
MOVE, COPY, FMT = 0x64df568, 0x64df508, 0x64df6b8
MERGE, LEFT, RIGHT = 0x3534700, 0x3526050, 0x35288f0
NODE = "alloc::collections::btree::node"
MARKER = NODE + "::marker"
VALUE = "core::option::Option<[u64; 4: usize]>"
KV = "state::Key, " + VALUE
ENTRY = f"alloc::collections::btree::map::entry::OccupiedEntry<{KV}>"
BALANCE = f"<{NODE}::BalancingContext<{KV}>>::"
trees.SYMBOLS[REMOVE] = f"<{trees.BT}<{KV}>>::remove::<state::Key>"
for address, kind, method in [(TRACK, "LeafOrInternal", "remove_kv_tracking"), (LEAF, "Leaf", "remove_leaf_kv")]:
    trees.SYMBOLS[address] = (
        f"<{NODE}::Handle<{NODE}::NodeRef<{MARKER}::Mut, {KV}, {MARKER}::{kind}>, {MARKER}::KV>>::"
        f"{method}::<<{ENTRY}>::remove_kv::{{closure#0}}, alloc::alloc::Global>")
trees.BINDINGS[REMOVE] = [TRACK, trees.D, 0x6468da0, trees.U, 0x797dd4, 0x64650f8, trees.P]
trees.BINDINGS[TRACK] = [LEAF, LEAF]
trees.MESSAGES.update({0x797dd4: b"assertion failed: self.height > 0",
                       0x797df5: b"assertion failed: src.len() == dst.len()",
                       0x797d97: b"internal error: entered unreachable code: empty internal node"})
bulk.HELPERS[LEAF] = [MOVE, MERGE, LEFT, RIGHT, trees.D, MOVE, COPY, MOVE, MOVE, COPY, LEFT, RIGHT,
                      0x797df5, 0x6465110, trees.P, 0x797d97, 0x64650e0, FMT]
bulk.SYMBOLS.update(trees.SYMBOLS)
bulk.SYMBOLS.update({MOVE: "memmove", COPY: "memcpy", FMT: "core::panicking::panic_fmt",
                     MERGE: BALANCE + "merge_tracking_child_edge::<alloc::alloc::Global>",
                     LEFT: BALANCE + "bulk_steal_left", RIGHT: BALANCE + "bulk_steal_right"})
bulk.GOT[FMT] = 0x1680e80


def caller(image):
    guard, site = 0x3ce49b7, 0x3ce49c7
    require(image.fdes[0x3ce49a0] == 0x3ce4c5b and image.fdes[0x3cdf1a0] == 0x3cdf6a6, "owners")
    raw = image.read(guard, 0x3ce49e0-guard, ".text")
    require(raw[:site-guard] == bytes.fromhex("31c0483b067117498d7608488d7c2408"), "tree branch")
    calls = {}
    for pc, dest in [(site, REMOVE), (0x3ce49db, 0x455bfa0), (0x3cdf335, 0x455bfa0), (0x3cdf38d, 0x38859c0)]:
        code = image.read(pc, 5, ".text")
        require(code == b"\xe8"+struct.pack("<i", dest-pc-5), "call")
        calls[hex(pc)] = dict(raw=code.hex(), target=hex(dest))
    return dict(guard=hex(guard), raw=raw.hex(), calls=calls)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "tagged" / "objects")
    body, row = trees.compare(objects, image, frames[REMOVE])
    child, track = trees.compare(objects, image, frames[TRACK])
    del track["source_offset"]
    leaf = bulk.helper(objects, image, frames[LEAF])
    unit, sym = trees.function(objects, trees.SYMBOLS[LEAF])
    for field in leaf["fields"]:
        dest = int(field["destination"], 16)
        kind = 9 if dest in bulk.GOT or dest in (MOVE, COPY) else 4 if dest in bulk.SYMBOLS else 2
        require(field["type"] == kind, "leaf type")
        if kind == 2:
            rel = unit["relocs"][sym["st_shndx"]][field["offset"]]
            field.update(trees.data_ref(objects, unit, unit["symbols"][rel["r_info_sym"]], dest, image))
    row["helpers"] = {hex(TRACK): dict(track, source=child.hex()), hex(LEAF): leaf}
    row["context"] = caller(image)
    redirected = bytearray.fromhex(row["raw_target"])
    struct.pack_into("<i", redirected, 0x180, LEAF-REMOVE-0x184)
    require(model.same(dict(body=body.hex(), fields=row["relocations"]), redirected)
            and REMOVE+0x184+struct.unpack_from("<i", redirected, 0x180)[0] != TRACK, "redirect")
    other = model.Objects(directory / "pair" / "objects")
    label = trees.SYMBOLS[REMOVE].replace("state::Key", "(u64, u64)")
    f, s = trees.function(other, label)
    alt = other.data(f, s["st_shndx"])
    require(s["st_size"] == len(alt) == 425, "two-word control")
    row["control"] = dict(symbol=label, length=len(alt), source=alt.hex())
    return body, [row]


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    seen = set()
    for i, row in enumerate(records):
        start = row["start"]
        if start in seen:
            raise ValueError("duplicate window start %#x" % start)
        seen.add(start)
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-alloc", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 alloc BTreeMap remove, representative tagged key",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, applicable LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def check_imports(image):
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.dyn")
    found = {r["r_offset"]: elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name
             for r in table.iter_relocations() if r["r_offset"] in (MOVE, COPY)
             and r["r_info_type"] == 6 and not r["r_addend"]}
    require(found == {MOVE: "memmove", COPY: "memcpy"}, "bulk imports")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    check_imports(image)
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1]
              if f["start"] in (REMOVE, TRACK, LEAF)}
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
    print("PASS callers, imports, operands, CFI, LSDA, flips, shifts, lengths, helper redirect, Rust controls")


if __name__ == "__main__":
    main()
