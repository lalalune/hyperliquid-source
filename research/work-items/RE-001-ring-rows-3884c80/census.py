"""Check two ring promotions and follow their helper references in the same objects."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("trees", HERE.parent / "RE-001-nested-clone-3924260/census.py")
trees = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trees)
model, require, digest = trees.model, trees.require, trees.digest
WINDOW_PREFIX = "node115-alloc-ring-rows-3884c80-"
M, D, A, C, R, U = trees.M, trees.D, trees.A, trees.C, trees.R, trees.U
N, T = 0x3884c80, 0x38859c0
SN, ST, ERR, CMP = 0x64e9210, 0x64e5520, 0x64df498, 0x64dfb50
DROP, GLUE, STEP, INNER = 0x3da4b00, 0x38eb340, 0x39094e0, 0x3935f50
GOT = {**trees.GOT, ERR: 0x141e264, SN: 0x36f0490, ST: 0x36f0020}
CALLS = {
    N: [0x3dab040, M, 0x35479c0, DROP, D, 0x4371a50, A, SN, GLUE, C, D, R, GLUE, R, C],
    T: [0x3dc71d0, M, 0x35620a0, D, 0x436d300, A, ST, D, R],
    DROP: [STEP, INNER, R, C],
    INNER: [STEP],
    STEP: [D]*4 + [0x646ebc0, U, 0x646ec38, U],
    GLUE: [DROP, D, D, R],
    0x4371a50: [CMP],
    0x436d300: [],
    GOT[SN]: [ERR, M, 0x3ea6860, D, ERR, 0x36ce640, R, C],
}
MISSES = {0x3dab040, 0x35479c0, 0x3dc71d0, 0x35620a0, GOT[ST]}
NAMES = {**trees.SYMBOLS, ERR: "alloc::raw_vec::handle_error", CMP: "memcmp",
         STEP: "<alloc::collections::btree::map::IntoIter<state::Address, ()>>::dying_next",
         INNER: f"<{trees.BT}<state::Address, ()> as core::ops::drop::Drop>::drop"}


def names(root, key, value, slot, small):
    pair = f"({key}, {value})"
    iterator = f"alloc::collections::vec_deque::into_iter::IntoIter<{pair}>"
    fn = (f"<{trees.BT}<{key}, {value}> as core::iter::traits::collect::FromIterator"
          f"<{pair}>>::from_iter")
    order = f"<[{pair}]>::sort_by<{fn}<{iterator}>::{{closure#0}}>::{{closure#0}}"
    vec, _, bulk = CALLS[root][:3]
    NAMES[root] = f"{fn}::<{iterator}>"
    NAMES[vec] = f"<alloc::vec::Vec<{pair}> as alloc::vec::spec_from_iter::SpecFromIter<{pair}, {iterator}>>::from_iter"
    NAMES[bulk] = ("<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned, "
                   f"{key}, {value}, alloc::collections::btree::node::marker::LeafOrInternal>>::bulk_push::"
                   f"<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<{key}, {value}, "
                   f"alloc::vec::into_iter::IntoIter<{pair}>>, alloc::alloc::Global>")
    NAMES[small] = f"core::slice::sort::shared::smallsort::insertion_sort_shift_left::<{pair}, {order}>"
    NAMES[slot] = f"core::slice::sort::stable::driftsort_main::<{pair}, {order}, alloc::vec::Vec<{pair}>>"
    if root == N:
        NAMES[DROP] = f"<alloc::vec::Vec<{pair}> as core::ops::drop::Drop>::drop"
        NAMES[GLUE] = f"core::ptr::drop_in_place::<alloc::vec::Vec<{pair}>>"
        NAMES[0x3ea6860] = f"core::slice::sort::stable::drift::sort::<{pair}, {order}>"
        NAMES[0x36ce640] = NAMES[GLUE]


names(N, "state::Address", f"({trees.BT}<state::Address, ()>, u64)", SN, 0x4371a50)
names(T, "state::Key", "core::option::Option<[u64; 4: usize]>", ST, 0x436d300)


def caller(image, root):
    owner, guard, pc, test, args = {
        N: (0x3bf1740, 0x3bf195b, 0x3bf19ac, "4885c00f95c1498b75184883fe40400f93c74084f90f8495000000",
            "488dbc24800000004889e6"),
        T: (0x3cdf1a0, 0x3cdf33d, 0x3cdf38d, "4885c00f95c2498b4f184883f940400f93c64084f20f848b000000",
            "488d7c24504889e6"),
    }[root]
    raw = image.read(guard, pc+5-guard, ".text")
    require(owner <= guard and pc+5 <= image.fdes[owner] and raw.startswith(bytes.fromhex(test))
            and raw.endswith(bytes.fromhex(args+"e8")+struct.pack("<i", root-pc-5)), "caller")
    return dict(start=owner, end=image.fdes[owner], guard=guard, call=pc, raw=raw.hex())


def check_imports(image):
    elf = ELFFile(io.BytesIO(image.data))
    require(image.read(R, 6, ".plt") == b"\xff\x25"+struct.pack("<i", 0x64ee178-R-6), "resume PLT")
    for name, slot, kind, symbol in [(".rela.plt", 0x64ee178, 7, "_Unwind_Resume"),
                                     (".rela.dyn", CMP, 6, "memcmp")]:
        table = elf.get_section_by_name(name)
        rel, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
        require(rel["r_info_type"] == kind and rel["r_addend"] == 0 and
                elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == symbol, "import")


def resolve(objects, unit, ref):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    fn, = [s for s in unit["symbols"] if s["st_shndx"] == ref["st_shndx"]
           and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    return unit, fn


def compare(objects, image, frames, start, function, helpers):
    unit, sym = function
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    frame = frames[start]
    code = image.read(start, frame["end"]-start, ".text")
    name = objects.names[sym.name]
    require(sym["st_value"] == 0 and sym["st_size"] == len(body), "STT_FUNC")
    row = dict(start=start, end=frame["end"], symbol=name, source_body_sha256=digest(body),
               target_body_sha256=digest(code), raw_target=code.hex())
    if start in MISSES:
        masked = set()
        for off in unit["relocs"].get(sec, {}):
            masked.update(range(off, off+4))
        diffs = [i for i, (a, b) in enumerate(zip(body, code)) if i not in masked and a != b]
        require(len(body) != len(code) or diffs, "unexpected helper match")
        return dict(row, status="miss", source=body.hex(), object_length=len(body),
                    differences=len(diffs) if len(body) == len(code) else None)

    require(len(body) == len(code), f"extent {start:#x}")
    fields = []
    for (off, rel), dest in zip(sorted(unit["relocs"].get(sec, {}).items()), CALLS[start], strict=True):
        ref = unit["symbols"][rel["r_info_sym"]]
        data = dest in (0x646ebc0, 0x646ec38)
        kind = 2 if data else 9 if dest in GOT or dest == CMP else 4
        require((rel["r_info_type"], rel["r_addend"]) == (kind, -4) and body[off:off+4] == bytes(4)
                and (not fields or off >= fields[-1]["offset"]+4), "RELA")
        field = dict(offset=off, type=kind, addend=-4, destination=hex(dest))
        if data:
            field.update(trees.data_ref(objects, unit, ref, dest, image))
        else:
            actual = objects.names[objects.name(unit, ref)]
            require(actual == NAMES[dest], f"symbol {dest:#x} {actual}")
            field["symbol"] = actual
        address = GOT.get(dest, dest)
        if dest in GOT:
            require(image.relative[dest] == address, "GOT")
            field["via_got"] = hex(address)
        if address in CALLS or address in MISSES:
            child = resolve(objects, unit, ref)
            require(objects.names[child[1].name] == NAMES[dest], "local definition")
            if address in helpers:
                require(helpers[address][0] == child, "inconsistent helper")
            else:
                helpers[address] = child, compare(objects, image, frames, address, child, helpers)
        fields.append(field)

    mask = dict(body=body.hex(), fields=fields)

    def accepts(raw):
        return model.same(mask, raw) and all(start+f["offset"]+4+struct.unpack_from("<i", raw, f["offset"])[0]
                                              == int(f["destination"], 16) for f in fields)

    require(accepts(code), f"body and targets {start:#x}")
    require(not accepts(code[:-1]) and not accepts(code+b"\0") and
            not accepts(image.read(start+1, len(code))), "boundaries")
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "flip")
    if start in (N, T):
        sort, = [f for f in fields if f["destination"] in (hex(SN), hex(ST))]
        bad = bytearray(code)
        off = sort["offset"]
        struct.pack_into("<i", bad, off, int(sort["via_got"], 16)-start-off-4)
        require(model.same(mask, bad) and not accepts(bad), "slot redirect")
    else:
        row["source"] = body.hex()
    return dict(row, raw_equal=sum(a == b for a, b in zip(body, code)), outside=len(body)-4*len(fields),
                relocations=fields, unwind=trees.base.unwind(unit, sym, image, frame))


def inspect(directory, image, frames):
    bodies, rows = b"", []
    for root, build, control in [(N, "nested", "single"), (T, "tagged", "reversed")]:
        objects = model.Objects(directory / build / "objects")
        unit, sym = trees.function(objects, NAMES[root])
        body = objects.data(unit, sym["st_shndx"])
        helpers = {}
        row = compare(objects, image, frames, root, (unit, sym), helpers)
        row.update(source_offset=len(bodies), context=caller(image, root),
                   helpers={hex(k): v[1] for k, v in sorted(helpers.items())})
        bodies += body
        other = model.Objects(directory / control / "objects")

        def emitted(address):
            f, s = trees.function(other, NAMES[address])
            return other.data(f, s["st_shndx"])

        alt = emitted(root)
        row["control"] = dict(build=control, source=alt.hex(), length=len(alt))
        if root == N:
            require(len(alt) == 421, "single consumer")
        else:
            short = emitted(0x436d300)
            require(alt == body and len(short) == 533, "key discrimination")
            row["control"]["small_sort"] = short.hex()
        rows.append(row)
    return bodies, rows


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
            source_kind="Rust 1.95.0 alloc BTreeMap from_iter, representative 56-byte row",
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
              if f["start"] in CALLS or f["start"] in MISSES}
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
                print("miss", r["object_length"], "vs", size, "unmasked differences", r["differences"], flush=True)
    print("PASS callers, imports, operands, CFI, LSDA, flips, shifts, lengths, sort redirects, Rust controls", flush=True)


if __name__ == "__main__":
    main()
