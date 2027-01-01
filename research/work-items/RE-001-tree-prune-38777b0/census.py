"""RE-001. Full-range BTreeMap extraction and the two removal helpers it reaches."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "clone", HERE.parent / "RE-001-nested-clone-3924260/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
model, require, digest = base.model, base.require, base.digest
WINDOW_PREFIX = "node115-alloc-tree-prune-"
ROOT, TRACK, LEAF = 0x38777b0, 0x35ba660, 0x35a50f0
TREE = "alloc::collections::btree::"
NODE = TREE + "node::"
KV = "u64, [u64; 3: usize]"
ARGS = KV + ", core::ops::range::RangeFull"
FILTER = "state::retain::{closure#1}"
ALLOC = "alloc::alloc::Global"
NEXT = f"<{TREE}map::ExtractIfInner<{ARGS}>>::next<{FILTER}, {ALLOC}>::{{closure#0}}"
BALANCE = f"<{NODE}BalancingContext<{KV}>>::"


def node(kind):
    return f"{NODE}NodeRef<{NODE}marker::Mut, {KV}, {NODE}marker::{kind}>"


def removal(kind, operation):
    if operation not in ("remove_kv_tracking", "remove_leaf_kv"):
        raise ValueError('unknown removal operation: ' + operation)
    return f"<{NODE}Handle<{node(kind)}, {NODE}marker::KV>>::{operation}::<{NEXT}, {ALLOC}>"


MEM = 0x64df568
GOT = {**base.GOT, 0x64df6b8: 0x1680e80}
SYMBOLS = {
    ROOT: f"<{TREE}map::ExtractIf<{ARGS}, {FILTER}> as core::iter::traits::iterator::Iterator>::next",
    TRACK: removal("LeafOrInternal", "remove_kv_tracking"),
    LEAF: removal("Leaf", "remove_leaf_kv"),
    MEM: "memmove",
    0x3531270: BALANCE + f"merge_tracking_child_edge::<{ALLOC}>",
    0x3522650: BALANCE + "bulk_steal_left",
    0x3527cf0: BALANCE + "bulk_steal_right",
    0x34afac0: f"<{node('LeafOrInternal')}>::fix_node_and_affected_ancestors::<{ALLOC}>",
    base.D: "_rjem_sdallocx", base.U: "core::option::unwrap_failed",
    base.P: "core::panicking::panic", 0x64df6b8: "core::panicking::panic_fmt",
}
MESSAGES = {0x797dd4: b"assertion failed: self.height > 0",
            0x797d97: b"internal error: entered unreachable code: empty internal node"}
BINDINGS = {
    ROOT: [TRACK],
    TRACK: [LEAF, LEAF],
    LEAF: [MEM, 0x3531270, 0x3522650, 0x3527cf0, 0x34afac0, base.D, 0x6465050, base.U,
           0x797dd4, 0x64650f8, base.P, 0x797d97, 0x64650e0, 0x64df6b8],
}


def context(image):
    owner, pc = 0x3ce9c80, 0x3ce9ea6
    raw = image.read(pc-6, 18, ".text")
    require(pc+12 <= image.fdes[owner] and raw == bytes.fromhex("4c89f74c89fee8") +
            struct.pack("<i", ROOT-pc-5) + bytes.fromhex("807c24700075ee"), "caller loop")
    return dict(site=hex(pc), owner=hex(owner), end=hex(image.fdes[owner]), raw=raw.hex())


def operand(objects, unit, rel, dest, image):
    ref = unit["symbols"][rel["r_info_sym"]]
    kind = 9 if dest in GOT or dest == MEM else 4 if dest in SYMBOLS else 2
    name = SYMBOLS.get(dest, "message" if dest in MESSAGES else "Location")
    require((kind == 2 or objects.names[objects.name(unit, ref)] == name) and
            (rel["r_info_type"], rel["r_addend"]) == (kind, -4), "operand " + hex(dest))
    field = dict(type=kind, addend=-4, symbol=name, destination=hex(dest))
    if dest in MESSAGES:
        if ref["st_shndx"] == "SHN_UNDEF":
            unit, ref = objects.globals[ref.name]
        message = MESSAGES[dest]
        start = ref["st_value"]
        data = objects.data(unit, ref["st_shndx"])[start:start+len(message)]
        require(data == message == image.read(dest, len(message)), "message")
        field["message"] = message.decode()
    elif kind == 2:
        field.update(base.data_ref(objects, unit, ref, dest, image))
    elif dest == MEM:
        elf = ELFFile(io.BytesIO(image.data))
        dyn = elf.get_section_by_name(".rela.dyn")
        entry, = [e for e in dyn.iter_relocations() if e["r_offset"] == dest]
        require(entry["r_info_type"] == 6 and entry["r_addend"] == 0 and
                elf.get_section(dyn["sh_link"]).get_symbol(entry["r_info_sym"]).name == name, "import")
    elif kind == 9:
        require(image.relative[dest] == GOT[dest], "GOT binding")
        field["via_got"] = hex(GOT[dest])
    else:
        field["target_sha256"] = digest(image.read(dest, image.fdes[dest]-dest, ".text"))
    return field


def compare(objects, image, frame):
    start, end = frame["start"], frame["end"]
    symbol = SYMBOLS[start]
    unit, sym = base.function(objects, symbol)
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    code = image.read(start, end-start, ".text")
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    fields = []
    free = set(range(len(body)))
    for (off, rel), dest in zip(sorted(unit["relocs"][sec].items()), BINDINGS[start], strict=True):
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        fields.append(dict(offset=off, **operand(objects, unit, rel, dest, image)))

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
    if start == ROOT:
        bad = bytearray(code)
        struct.pack_into("<i", bad, 0x17a, LEAF-start-0x17e)
        require(model.same(dict(body=body.hex(), fields=fields), bad) and not accepts(bad), "redirect")
    return body, dict(start=start, end=end, symbol=symbol,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), unwind=base.base.unwind(unit, sym, image, frame), relocations=fields)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "probe" / "objects")
    body, row = compare(objects, image, frames[ROOT])
    row.update(context=context(image), source_offset=0, helpers={})
    for start in (TRACK, LEAF):
        child, evidence = compare(objects, image, frames[start])
        row["helpers"][hex(start)] = dict(evidence, raw_source=child.hex())
    tail = model.Objects(directory / "tail" / "objects")
    unit, sym = base.function(tail, SYMBOLS[ROOT])
    wrong = tail.data(unit, sym["st_shndx"])
    require(len(wrong) == sym["st_size"] == len(body) and
            [(i, a, b) for i, (a, b) in enumerate(zip(body, wrong)) if a != b] ==
            [(124, 0x68, 0x70)], "third word")
    require(not model.same(dict(body=wrong.hex(), fields=row["relocations"]),
                           bytes.fromhex(row["raw_target"])), "third word accepted")
    return body, [row], dict(third_word=wrong.hex(), offset=124, sha256=digest(wrong))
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
            source_kind="Rust 1.95.0 alloc BTreeMap extract_if, representative spot row layout",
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
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in BINDINGS}
    body, rows, control = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows, control), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows, control=control)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    print("third word rejected at", control["offset"], control["sha256"])
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
    print("PASS contexts, operands, CFI, no LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
