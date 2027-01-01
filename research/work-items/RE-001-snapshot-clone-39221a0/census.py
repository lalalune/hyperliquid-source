"""Check the active member subtree and both storage arms of the nested map."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-alloc-snapshot-clone-"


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
ROOT, CHILD, FLAT = 0x39221a0, 0x391db10, 0x4584350
LOCAL, VALUE, OUTER, INNER = 0x38f8c30, 0x34ab8e0, 0x38ed690, 0x38fe980
MOVE, COPY, OVERFLOW, LOCATION = 0x64df568, 0x64df508, 0x64df520, 0x646e110
M, A, D, C, R, ERR = trees.M, trees.A, trees.D, trees.C, trees.R, ring.ERR
KV, PAIR = "[u8; 32: usize], state::Value", "[u8; 20: usize], u64"
trees.SYMBOLS.update({
    ROOT: f"{trees.CLONE}<{KV}, alloc::alloc::Global>",
    CHILD: f"{trees.CLONE}<{PAIR}, alloc::alloc::Global>",
    FLAT: f"<alloc::collections::vec_deque::VecDeque<({PAIR})> as core::clone::Clone>::clone",
    LOCAL: "core::ptr::drop_in_place::<state::Value>", VALUE: "core::ptr::drop_in_place::<state::Value>",
    INNER: f"<{trees.BT}<{PAIR}> as core::ops::drop::Drop>::drop",
    OUTER: f"<{trees.BT}<{KV}> as core::ops::drop::Drop>::drop"})
trees.BINDINGS[ROOT] = (
    [M, CHILD, FLAT, M, M, CHILD, FLAT] + trees.EDGE + trees.CAPACITY + [A] + trees.COPY*2 +
    trees.ALLOC[1:] + [LOCAL, D, LOCAL, VALUE, OUTER, C, VALUE, OUTER, R, C, C])
trees.BINDINGS[CHILD] = [M]*3 + trees.EDGE + trees.CAPACITY + trees.ALLOC + [D, INNER, INNER, R, C]
bulk.SYMBOLS.update(trees.SYMBOLS)
bulk.SYMBOLS.update({MOVE: "memmove", COPY: "memcpy", ERR: "alloc::raw_vec::handle_error",
                     OVERFLOW: "core::panicking::panic_const::panic_const_add_overflow",
                     0x43bd910: "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>"})
bulk.GOT.update({ERR: 0x141e264, OVERFLOW: 0x1681da0})
bulk.HELPERS[FLAT] = [ERR, M, 0x43bd910, MOVE, COPY, LOCATION, OVERFLOW, ERR, D, R]


def caller(image):
    branch = image.read(0x36cad4b, 45, ".text")
    require(image.fdes[0x36cab90] == 0x36cb1ac and branch == bytes.fromhex(
        "488d732031c0483b06712b48837b38007449488b73284885f60f84e6030000488b5330488d7c2410e8")
        + struct.pack("<i", ROOT-0x36cad78), "publisher tree path")
    require(image.read(0x36cad86, 5, ".text") == b"\xe8"+struct.pack("<i", 0x457fdc0-0x36cad8b),
            "publisher flat path")
    return dict(owner=hex(0x36cab90), site=hex(0x36cad73), branch=branch.hex())


def deque(objects, image, frame):
    record = bulk.helper(objects, image, frame)
    unit, sym = trees.function(objects, trees.SYMBOLS[FLAT])
    for field in record["fields"]:
        address = int(field["destination"], 16)
        kind = 2 if address == LOCATION else 9 if address in bulk.GOT or address in (MOVE, COPY) else 4
        require(field["type"] == kind, "deque operand")
        if address != LOCATION:
            continue
        rel = unit["relocs"][sym["st_shndx"]][field["offset"]]
        ref = unit["symbols"][rel["r_info_sym"]]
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
        field.update(path=path.decode(), line=141, column=17)
    return record


def inspect(directory, image, frames):
    objects = model.Objects(directory / "snapshot" / "objects")
    rows = {}
    for start, recursive in [(ROOT, (0x39221d3, 0x3922394)), (CHILD, (0x391db45, 0x391dc1c))]:
        body, record = trees.compare(objects, image, frames[start])
        for pc in recursive:
            off = pc-start
            require(body[off:off+5] == b"\xe8"+struct.pack("<i", -off-5) ==
                    image.read(pc, 5, ".text"), "unmasked recursion")
        record["self_calls"] = [hex(pc) for pc in recursive]
        rows[start] = body, record
    body, row = rows[ROOT]
    child, second = rows[CHILD]
    del second["source_offset"]
    row["context"] = caller(image)
    row["helpers"] = {hex(CHILD): dict(second, source=child.hex()), hex(FLAT): deque(objects, image, frames[FLAT])}
    misses = {}
    for owner, targets in [(ROOT, [LOCAL, VALUE, OUTER]), (CHILD, [INNER])]:
        unit, sym = trees.function(objects, trees.SYMBOLS[owner])
        for target in targets:
            offsets = [f["offset"] for f in rows[owner][1]["relocations"] if f["destination"] == hex(target)]
            functions = []
            for pos in offsets:
                ref = unit["symbols"][unit["relocs"][sym["st_shndx"]][pos]["r_info_sym"]]
                functions.append(ring.resolve(objects, unit, ref))
            f, s = functions[0]
            require(all(pair == (f, s) for pair in functions), "drop definition")
            code = objects.data(f, s["st_shndx"])
            end = image.fdes[target]
            require(len(code) == s["st_size"] != end-target, "cleanup extent")
            misses[hex(target)] = dict(start=target, end=end, status="extent mismatch", object_length=len(code),
                                       source=code.hex(), raw_target=image.read(target, end-target, ".text").hex())
    row["helpers"].update(misses)
    other = model.Objects(directory / "control" / "objects")
    unit, sym = trees.function(other, row["symbol"])
    alt = other.data(unit, sym["st_shndx"])
    require(len(alt) == sym["st_size"] == 1338, "two-unit control")
    row["control"] = dict(length=len(alt), source=alt.hex())
    return body, [row]


def check_imports(image):
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.dyn")
    pairs = [(r["r_offset"], elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name)
             for r in table.iter_relocations() if r["r_offset"] in (MOVE, COPY)
             and r["r_info_type"] == 6 and not r["r_addend"]]
    # A dict comprehension silently kept only the last relocation per
    # slot, so a duplicate entry for MOVE/COPY (e.g. pointing at the
    # wrong import) was invisible as long as the final one matched.
    require(len(pairs) == len({off for off, _ in pairs}), "duplicate bulk import")
    found = dict(pairs)
    require(found == {MOVE: "memmove", COPY: "memcpy"}, "bulk imports")


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-alloc", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 alloc BTreeMap clone_subtree, representative validator member layout",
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
              if f["start"] in (ROOT, CHILD, FLAT)}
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
                print("miss", r["object_length"], "vs", size)
    print("PASS callers, imports, operands, CFI, LSDA, flips, shifts, lengths, self calls, Rust control")


if __name__ == "__main__":
    main()
