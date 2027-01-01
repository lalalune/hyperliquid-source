"""RE-001. Rebuild one nested BTreeMap clone and check its five local helpers."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "drains", HERE.parent / "RE-001-vector-drains-393bb00/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
model, require, digest = base.model, base.require, base.digest
WINDOW_PREFIX = "node115-alloc-nested-clone-3924260-"
ROOT, CHILD, INNER, OUTER, STEP, GUARD = 0x3924260, 0x3925ee0, 0x3930d60, 0x38f0e60, 0x3904b80, 0x38f4ea0
BT = "alloc::collections::btree::map::BTreeMap"
CLONE = f"<{BT}<_, _, _> as core::clone::Clone>::clone::clone_subtree::"
KV = "[u8; 20: usize], state::Values"
SYMBOLS = {
    ROOT: f"{CLONE}<{KV}, alloc::alloc::Global>",
    CHILD: f"{CLONE}<u32, (), alloc::alloc::Global>",
    INNER: f"<{BT}<u32, ()> as core::ops::drop::Drop>::drop",
    OUTER: f"{base.DROP}{BT}<{KV}>>",
    STEP: f"<{base.IT}<{KV}>>::dying_next",
    GUARD: f"{base.DROP}<{base.IT}<_, _, _> as core::ops::drop::Drop>::drop::DropGuard<{KV}, alloc::alloc::Global>>",
}
M, A, D, P, U, C, R = 0x64df480, 0x64df490, 0x64df4a0, 0x64df730, 0x64df830, 0x64df4c0, 0x63f0a50
GOT = {**base.GOT, M: 0x6355830, A: 0x141e251, P: 0x1680e60}
SYMBOLS.update({M: "_rjem_malloc", A: "alloc::alloc::handle_alloc_error", D: "_rjem_sdallocx",
                P: "core::panicking::panic", U: base.UNWRAP[1], C: base.PANIC[1], R: "_Unwind_Resume"})
HEIGHT, INDEX = 0x797d67, 0x4585c0
MESSAGES = {HEIGHT: b"assertion failed: edge.height == self.height - 1",
            INDEX: b"assertion failed: idx < CAPACITY"}
EDGE = [0x6465098, HEIGHT, INDEX, 0x64650b0, P]
CAPACITY = [INDEX, 0x6465080, P]
ALLOC = [A, 0x646f260, U, A, 0x64650c8, U, A]
COPY = [0x646f278, U]
NEXT = [D]*4 + [0x646ebc0, U]
BINDINGS = {
    ROOT: [M, CHILD, M, M, CHILD] + EDGE + COPY + CAPACITY + COPY + ALLOC +
          [INNER, D, INNER, INNER, OUTER, C, INNER, OUTER, R, C, C],
    CHILD: [M]*3 + EDGE + CAPACITY + ALLOC + [D, INNER, INNER, R, C],
    INNER: NEXT,
    OUTER: [STEP, INNER, STEP, GUARD, R, C],
    STEP: NEXT + [0x646ec38, U],
    GUARD: [STEP, INNER, STEP],
}


def data_ref(objects, unit, ref, dest, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    n, at = ref["st_shndx"], ref["st_value"]
    data = objects.data(unit, n)[at:]
    if dest in MESSAGES:
        message = MESSAGES[dest]
        require(data[:len(message)] == image.read(dest, len(message)) == message, "assertion")
        return dict(message=message.decode())
    require(data[:24] == image.read(dest, 24), "Location")
    zero, size, line, column = struct.unpack_from("<QQII", data)
    rel = unit["relocs"][n][at]
    require(zero == 0 and rel["r_info_type"] == 1, "path reference")
    path = unit["symbols"][rel["r_info_sym"]]
    if path["st_shndx"] == "SHN_UNDEF":
        unit, path = objects.globals[path.name]
    off = path["st_value"] + rel["r_addend"]
    text = objects.data(unit, path["st_shndx"])[off:off+size]
    require(text == image.read(image.relative[dest], size) and b"/btree/" in text, "source path")
    return dict(path=text.decode(), line=line, column=column)


def context(image):
    owner, pc = 0x3d1d8f0, 0x3d1d973
    raw = image.read(pc-7, 12, ".text")
    require(pc+5 <= image.fdes[owner] and raw == bytes.fromhex("498b56104889e7e8") +
            struct.pack("<i", ROOT-pc-5), "caller")
    return dict(site=hex(pc), owner=hex(owner), end=hex(image.fdes[owner]), raw=raw.hex())


def function(objects, name):
    pair, = [(f, s) for f in objects.files for s in f["symbols"]
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and objects.names[s.name] == name]
    return pair


def compare(objects, image, frame):
    start, end = frame["start"], frame["end"]
    symbol = SYMBOLS[start]
    unit, sym = function(objects, symbol)
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    code = image.read(start, end-start, ".text")
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    fields = []
    free = set(range(len(body)))
    for (off, rel), dest in zip(sorted(unit["relocs"][sec].items()), BINDINGS[start], strict=True):
        ref = unit["symbols"][rel["r_info_sym"]]
        kind = 9 if dest in GOT else 4 if dest in SYMBOLS else 2
        name = SYMBOLS.get(dest, "message" if dest in MESSAGES else "Location")
        require((kind == 2 or objects.names[objects.name(unit, ref)] == name) and
                (rel["r_info_type"], rel["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 2:
            field.update(data_ref(objects, unit, ref, dest, image))
        elif kind == 9:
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
    if start == ROOT:
        for pc in (0x3924298, 0x39243c8):
            require(code[pc-start:pc-start+5] == b"\xe8"+struct.pack("<i", start-pc-5), "self call")
        bad = bytearray(code)
        struct.pack_into("<i", bad, 0x115, ROOT-start-0x119)
        require(model.same(dict(body=body.hex(), fields=fields), bad) and not accepts(bad), "redirect")
    return body, dict(start=start, end=end, symbol=symbol, source_offset=0,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), unwind=base.unwind(unit, sym, image, frame), relocations=fields)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "probe" / "objects")
    body, row = compare(objects, image, frames[ROOT])
    row["context"] = context(image)
    row["helpers"] = {}
    for start in BINDINGS:
        if start == ROOT:
            continue
        child, evidence = compare(objects, image, frames[start])
        del evidence["source_offset"]
        row["helpers"][hex(start)] = dict(evidence, raw_source=child.hex())
    alternate = model.Objects(directory / "set" / "objects")
    unit, sym = function(alternate, SYMBOLS[ROOT])
    require(alternate.data(unit, sym["st_shndx"]) == body, "wrapped set body")
    alt = []
    for off, r in sorted(unit["relocs"][sym["st_shndx"]].items()):
        name = alternate.names[alternate.name(unit, unit["symbols"][r["r_info_sym"]])]
        alt.append((off, r["r_info_type"], r["r_addend"], name if r["r_info_type"] != 2 else None))
    require([(f["offset"], f["type"], f["addend"], f["symbol"] if f["type"] != 2 else None)
             for f in row["relocations"]] == [(i, k, a, n.replace("alloc::collections::btree::set_val::SetValZST", "()")
                                               if n else None) for i, k, a, n in alt], "set operands")
    bare = model.Objects(directory / "bare" / "objects")
    unit, sym = function(bare, SYMBOLS[ROOT].replace("state::Values", BT+"<u32, ()>"))
    wrong = bare.data(unit, sym["st_shndx"])
    require(len(wrong) == sym["st_size"] == 1353, "bare control")
    return body, [row], dict(bare_length=len(wrong), bare_sha256=digest(wrong),
                             set_body_sha256=digest(body), set_fields=alt)


def build_delta(records, bodies_sha, census_sha):
    if not records:
        raise ValueError('empty records')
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
            source_kind="Rust 1.95.0 alloc BTreeMap clone, representative nested map layout",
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
    print("bare control", control["bare_length"], "wrapped set", control["set_body_sha256"])
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
