"""RE-001. Tree extraction with default leverage comparison."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "prune", HERE.parents[2] / "research/work-items/RE-001-tree-prune-38777b0/census.py")
prune = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prune)
base = prune.base
model, require, digest = base.model, base.require, base.digest
WINDOW_PREFIX = "node115-alloc-leverage-prune-"
ROOT, TRACK, LEAF = 0x38789d0, 0x35b5fe0, 0x35b4890
META = 0x420adb0
NODE = prune.NODE
KV = "u64, state::AssetEntry"
ARGS = KV + ", core::ops::range::RangeFull"
FILTER = "state::retain::{closure#1}"
ALLOC = "alloc::alloc::Global"
NEXT = f"<{prune.TREE}map::ExtractIfInner<{ARGS}>>::next<{FILTER}, {ALLOC}>::{{closure#0}}"
BALANCE = f"<{NODE}BalancingContext<{KV}>>::"


def node(kind):
    return f"{NODE}NodeRef<{NODE}marker::Mut, {KV}, {NODE}marker::{kind}>"


def removal(kind, operation):
    return f"<{NODE}Handle<{node(kind)}, {NODE}marker::KV>>::{operation}::<{NEXT}, {ALLOC}>"


MEM = prune.MEM
SYMBOLS = {
    ROOT: f"<{prune.TREE}map::ExtractIf<{ARGS}, {FILTER}> as core::iter::traits::iterator::Iterator>::next",
    TRACK: removal("LeafOrInternal", "remove_kv_tracking"),
    LEAF: removal("Leaf", "remove_leaf_kv"),
    META: "state::meta::perp_default_leverage_420adb0",
    0x352fcb0: BALANCE + f"merge_tracking_child_edge::<{ALLOC}>",
    0x35255d0: BALANCE + "bulk_steal_left",
    0x352f500: BALANCE + "bulk_steal_right",
    0x34af540: f"<{node('LeafOrInternal')}>::fix_node_and_affected_ancestors::<{ALLOC}>",
}
BINDINGS = {
    ROOT: [META, TRACK],
    TRACK: [LEAF, LEAF],
    LEAF: [MEM, 0x352fcb0, 0x35255d0, 0x352f500, 0x34af540, *prune.BINDINGS[prune.LEAF][5:]],
}


def context(image):
    owner, pc = 0x3cea900, 0x3ceab26
    raw = image.read(pc-6, 18, ".text")
    require(pc+12 <= image.fdes[owner] and raw == bytes.fromhex("4c89f74c89fee8") +
            struct.pack("<i", ROOT-pc-5) + bytes.fromhex("837c24700275ee"), "caller loop")
    return dict(site=hex(pc), owner=hex(owner), end=hex(image.fdes[owner]), raw=raw.hex())


def operand(objects, unit, rel, dest, image):
    if dest not in SYMBOLS:
        return prune.operand(objects, unit, rel, dest, image)
    ref = unit["symbols"][rel["r_info_sym"]]
    name = objects.names[objects.name(unit, ref)]
    require(name == SYMBOLS[dest] and (rel["r_info_type"], rel["r_addend"]) == (4, -4), "call")
    return dict(type=4, addend=-4, symbol=name, destination=hex(dest),
                target_sha256=digest(image.read(dest, image.fdes[dest]-dest, ".text")))


def leverage(objects, directory, image, frame):
    """Check the split build and retain the single-crate miss."""
    lib = objects
    unit, sym = base.function(lib, SYMBOLS[META])
    sec = sym["st_shndx"]
    code = image.read(META, image.fdes[META]-META, ".text")
    body = lib.data(unit, sec)
    require(len(body) == len(code) == sym["st_size"] == 409 and sym["st_value"] == 0, "default extent")
    fields = []
    refs = [(0x5e, 9, 0x64e6dc0, "assets::margin_table_tier_lookup"),
            (0x18f, 2, 0x64768a8, "Location"),
            (0x195, 9, 0x64df830, "core::option::unwrap_failed")]
    for (off, rel), (at, kind, dest, name) in zip(sorted(unit["relocs"][sec].items()), refs, strict=True):
        require((off, rel["r_info_type"], rel["r_addend"]) == (at, kind, -4) and
                META + off + 4 + struct.unpack_from("<i", code, off)[0] == dest, "default operand")
        ref = unit["symbols"][rel["r_info_sym"]]
        field = dict(offset=off, type=kind, destination=hex(dest), symbol=name, addend=-4)
        if kind == 9:
            require(lib.names[lib.name(unit, ref)] == name and
                    image.relative[dest] == (0x3c43150 if off == 0x5e else 0x1680c10), "default GOT")
            field["via_got"] = hex(image.relative[dest])
        else:
            require(image.read(dest, 24) == struct.pack("<QQII", 0, 19, 163, 38) and
                    image.read(image.relative[dest], 19) == b"l1/src/perp_meta.rs", "target Location")
            field["target_location"] = "l1/src/perp_meta.rs:163:38"
        fields.append(field)
    require(model.same(dict(body=body.hex(), fields=fields), code), "split body")
    control = model.Objects(directory / "local" / "objects")
    other, symbol = base.function(control, SYMBOLS[META])
    idx = symbol["st_shndx"]
    local = control.data(other, idx)
    offsets = sorted(other["relocs"][idx])
    skip = {i+j for i in offsets for j in range(4)}
    diff = [i for i, (a, b) in enumerate(zip(local, code)) if a != b and i not in skip]
    require(len(local) == len(code) and offsets == [93, 399, 405] and len(diff) == 56, "local miss")
    return dict(start=META, end=frame["end"], raw_target=code.hex(), split_source=body.hex(),
                split_fields=fields, local_source=local.hex(), local_offsets=offsets,
                local_differences=diff, split_unwind=base.base.unwind(unit, sym, image, frame))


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
        struct.pack_into("<i", bad, 0x233, LEAF-start-0x237)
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
    row["helpers"][hex(META)] = leverage(objects, directory, image, frames[META])
    tail = model.Objects(directory / "tail" / "objects")
    unit, sym = base.function(tail, SYMBOLS[ROOT])
    wrong = tail.data(unit, sym["st_shndx"])
    require(len(wrong) == sym["st_size"] == len(body) and
            [(i, a, b) for i, (a, b) in enumerate(zip(body, wrong)) if a != b] ==
            [(180, 0x30, 0x38)], "tail word")
    require(not model.same(dict(body=wrong.hex(), fields=row["relocations"]),
                           bytes.fromhex(row["raw_target"])), "tail word accepted")
    return body, [row], dict(tail_word=wrong.hex(), offset=180, sha256=digest(wrong))

def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    if len({row["start"] for row in records}) != len(records):
        raise ValueError('duplicate window start')
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-alloc", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 alloc BTreeMap extract_if, representative leverage row layout",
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
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in (*BINDINGS, META)}
    body, rows, control = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows, control), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows, control=control)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    print("tail word rejected at", control["offset"], control["sha256"])
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
    print("PASS contexts, operands, CFI, no LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
