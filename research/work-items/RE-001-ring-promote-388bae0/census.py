"""RE-001. Compare L1Map's promotion collector and inspect all direct dependencies."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "clone", HERE.parents[2] / "research/work-items/RE-001-nested-clone-3924260/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
model, require, digest = base.model, base.require, base.digest
WINDOW_PREFIX = "node115-alloc-ring-promote-"
ROOT, VECTOR, BULK, SMALL, SORT = 0x388bae0, 0x3daf870, 0x3564290, 0x4370370, 0x36e6fa0
M, D, A, R, S = base.M, base.D, base.A, base.R, 0x64e9088
GOT = {**base.GOT, S: SORT}
V = "core::option::Option<[u64; 3: usize]>"
PAIR = f"(u64, {V})"
ITER = f"alloc::collections::vec_deque::into_iter::IntoIter<{PAIR}>"
FN = (f"<alloc::collections::btree::map::BTreeMap<u64, {V}> as "
      f"core::iter::traits::collect::FromIterator<{PAIR}>>::from_iter")
ORDER = f"<[{PAIR}]>::sort_by<{FN}<{ITER}>::{{closure#0}}>::{{closure#0}}"
SYMBOLS = {
    ROOT: f"{FN}::<{ITER}>",
    VECTOR: f"<alloc::vec::Vec<{PAIR}> as alloc::vec::spec_from_iter::SpecFromIter<{PAIR}, {ITER}>>::from_iter",
    SMALL: f"core::slice::sort::shared::smallsort::insertion_sort_shift_left::<{PAIR}, {ORDER}>",
    S: f"core::slice::sort::stable::driftsort_main::<{PAIR}, {ORDER}, alloc::vec::Vec<{PAIR}>>",
    BULK: ("<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned, "
           f"u64, {V}, alloc::collections::btree::node::marker::LeafOrInternal>>::bulk_push::"
           f"<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<u64, {V}, "
           f"alloc::vec::into_iter::IntoIter<{PAIR}>>, alloc::alloc::Global>"),
    M: "_rjem_malloc", D: "_rjem_sdallocx", A: "alloc::alloc::handle_alloc_error", R: "_Unwind_Resume",
}
BINDINGS = {ROOT: [VECTOR, M, BULK, D, SMALL, A, S, D, R]}
HELPERS = {
    BULK: [M, M, M, D, 0x64df568, 0x64df568, 0x64df508, 0x64df508, 0x64df568,
           0x64df508, 0x797cfc, 0x6465038, base.P, A, 0x797ed4, 0x64651a0, base.P, A,
           0x4585c0, 0x64650b0, base.P, A, 0x64650c8, base.U, D, D, R],
    SMALL: [],
    SORT: [0x64df498, M, 0x3ddec70, D, 0x64df498, R, D, R],
}


def context(image):
    owner, pc = 0x3cdd240, 0x3cdd431
    raw = image.read(pc-10, 15, ".text")
    require(pc+5 <= image.fdes[owner] and raw == bytes.fromhex("488d7c2470488d742410e8") +
            struct.pack("<i", ROOT-pc-5), "caller")
    return dict(site=hex(pc), owner=hex(owner), end=hex(image.fdes[owner]), raw=raw.hex())


def helper(objects, image, frame):
    dest, end = frame["start"], frame["end"]
    unit, sym = base.function(objects, SYMBOLS[S if dest == SORT else dest])
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    code = image.read(dest, end-dest, ".text")
    require(sym["st_value"] == 0 and sym["st_size"] == len(body), "helper extent")
    row = dict(start=dest, end=end, source=body.hex(), target=code.hex())
    if dest == VECTOR:
        require(len(body) == 450 and len(code) == 706, "vector extent miss")
        return dict(row, status="extent mismatch")
    fields = []
    require(len(body) == len(code), "aligned helper")
    for (off, rel), address in zip(sorted(unit["relocs"].get(sec, {}).items()), HELPERS[dest], strict=True):
        kind = rel["r_info_type"]
        require(kind in (2, 4, 9) and rel["r_addend"] == -4 and
                body[off:off+4] == bytes(4) and
                dest+off+4+struct.unpack_from("<i", code, off)[0] == address, "helper operand")
        ref = unit["symbols"][rel["r_info_sym"]]
        symbol = "data" if kind == 2 else objects.names[objects.name(unit, ref)]
        field = dict(offset=off, type=kind, destination=hex(address), symbol=symbol)
        if address in GOT:
            require(kind == 9 and image.relative[address] == GOT[address], "helper GOT")
        if address in SYMBOLS:
            require(symbol == SYMBOLS[address], "helper reference")
        if address in (0x6465038, 0x64651a0, 0x64650b0, 0x64650c8):
            field.update(base.data_ref(objects, unit, ref, address, image))
        if address in (0x797cfc, 0x797ed4, 0x4585c0):
            message = {0x797cfc: b"assertion failed: len > 0", 0x797ed4: b"assertion failed: old_left_len >= count",
                       0x4585c0: b"assertion failed: idx < CAPACITY"}[address]
            f, s = objects.globals[ref.name] if ref["st_shndx"] == "SHN_UNDEF" else (unit, ref)
            at = s["st_value"]
            require(objects.data(f, s["st_shndx"])[at:at+len(message)] == message ==
                    image.read(address, len(message)), "assertion")
            field["message"] = message.decode()
        fields.append(field)
    require(model.same(dict(body=body.hex(), fields=fields), code), "helper body")
    return dict(row, fields=fields, raw_equal=sum(a == b for a, b in zip(body, code)),
                outside=len(body)-4*len(fields), unwind=base.base.unwind(unit, sym, image, frame))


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
        ref = unit["symbols"][rel["r_info_sym"]]
        kind = 9 if dest in GOT else 4
        name = SYMBOLS[dest]
        require(objects.names[objects.name(unit, ref)] == name and
                (rel["r_info_type"], rel["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 9:
            require(image.relative[dest] == GOT[dest], "GOT binding")
            field["via_got"] = hex(GOT[dest])
        elif dest == R:
            elf = ELFFile(io.BytesIO(image.data))
            plt = elf.get_section_by_name(".plt")
            pos = dest-plt["sh_addr"]
            require(plt.data()[pos:pos+6] == b"\xff\x25"+struct.pack("<i", 0x64ee178-dest-6), "PLT")
            rel = elf.get_section_by_name(".rela.plt")
            entry, = [e for e in rel.iter_relocations() if e["r_offset"] == 0x64ee178]
            require(entry["r_info_type"] == 7 and
                    elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"]).name == name, "import")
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
    bad = bytearray(code)
    struct.pack_into("<i", bad, 0x16a, SORT-start-0x16e)
    require(model.same(dict(body=body.hex(), fields=fields), bad) and not accepts(bad), "slot redirect")
    return body, dict(start=start, end=end, symbol=symbol, source_offset=0,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), unwind=base.base.unwind(unit, sym, image, frame), relocations=fields)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "probe" / "objects")
    body, row = compare(objects, image, frames[ROOT])
    row["context"] = context(image)
    row["helpers"] = {}
    for k in (VECTOR, BULK, SMALL, SORT):
        row["helpers"][hex(k)] = helper(objects, image, frames[k])
    plain = model.Objects(directory / "plain" / "objects")
    unit, sym = base.function(plain, SYMBOLS[ROOT].replace(V, "[u64; 4: usize]"))
    wrong = plain.data(unit, sym["st_shndx"])
    require(len(wrong) == sym["st_size"] == 419, "non-optional control")
    return body, [row], dict(plain_length=len(wrong), plain=wrong.hex(), sha256=digest(wrong))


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
            source_kind="Rust 1.95.0 alloc BTreeMap from_iter, representative 40-byte row",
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
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in (ROOT, VECTOR, *HELPERS)}
    body, rows, control = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows, control), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows, control=control)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body), flush=True)
    print("non-optional control", control["plain_length"], control["sha256"], flush=True)
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"), flush=True)
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls", flush=True)


if __name__ == "__main__":
    main()
