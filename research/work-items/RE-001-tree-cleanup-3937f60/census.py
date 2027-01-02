"""RE-001 #3906. Tree and iterator cleanup. Adapted from RE-001-record-cleanup-38f7260."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "visitor", HERE.parents[2] / "research/work-items/RE-001-map-evm-state-378eb40/census.py")
visitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitor)
model, require, digest = visitor.model, visitor.require, visitor.digest
WINDOW_PREFIX = "node115-core-tree-cleanup-"
ROOT = 0x393e8e0
DROP = "core::ptr::drop_in_place::<"
ITER = "alloc::collections::btree::map::IntoIter"
ARGS = "u64, state::Epoch"
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
WALK = (4, f"<{ITER}<{ARGS}>>::dying_next", 0x3906900)
EPOCH = (4, DROP + "state::Epoch>", 0x38f6d60)
GUARD = (4, DROP + f"<{ITER}<_, _, _> as core::ops::drop::Drop>::drop::DropGuard<{ARGS}, alloc::alloc::Global>>",
         0x38f2e30)
TREE = "alloc::collections::btree::map::BTreeMap"
ACCOUNT = 0x3937f60
PAIR = "[u8; 20: usize], state::Account"
WORD = "[u64; 4: usize]"
SLOTS = (4, f"{DROP}core::option::Option<{TREE}<{WORD}, {WORD}>>>", 0x38f25f0)
ADVANCE = (4, f"<{ITER}<{PAIR}>>::dying_next", 0x3912740)
CLEAN = (4, DROP + f"<{ITER}<_, _, _> as core::ops::drop::Drop>::drop::DropGuard<{PAIR}, alloc::alloc::Global>>",
         0x38f3bc0)
PAIR_ROOT = 0x3b64f40
USERS = (4, f"<{ITER}<[u8; 20: usize], ()>>::dying_next", 0x39094e0)
TAIL = (4, f"<{TREE}<u32, ()> as core::ops::drop::Drop>::drop", 0x3930d60)
SITES = {
    PAIR_ROOT: (DROP + "state::Pair>", [USERS, TAIL, TAIL, RESUME, PANIC]),
    ROOT: (f"{DROP}{ITER}<{ARGS}>>", [WALK, EPOCH, WALK, GUARD, RESUME, PANIC]),
    ACCOUNT: (f"{DROP}{TREE}<{PAIR}>>", [ADVANCE, SLOTS, ADVANCE, SLOTS, PANIC, CLEAN, RESUME, PANIC]),
    CLEAN[2]: (CLEAN[1], [ADVANCE, SLOTS, ADVANCE, SLOTS, RESUME, PANIC]),
}


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind=("Rust 1.95.0 core drop glue, node115-base L1Map epoch layout" if start == ROOT
                         else "Rust 1.95.0 core drop glue, two unit-valued BTreeMaps" if start == PAIR_ROOT
                         else "Rust 1.95.0 core drop glue, representative map layout with bytes 1.11.1"),
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def context(image, start):
    if start == PAIR_ROOT:
        calls = {}
        for owner, end, pc, prefix in [
                (0x39fa4c0, 0x39fba6b, 0x39fb7f0, "4989c64c89e7"),
                (0x39fa4c0, 0x39fba6b, 0x39fb884, "4989c64c89ff"),
                (0x3a3e650, 0x3a3f8e0, 0x3a3f652, "4c89e74989c4"),
                (0x3a3e650, 0x3a3f8e0, 0x3a3f67e, "4989c44c89ff")]:
            require(image.fdes[owner] == end and owner < pc < end, "pair caller")
            raw = image.read(pc-6, 11, ".text")
            require(raw == bytes.fromhex(prefix+"e8") + struct.pack("<i", start-pc-5), "pair call")
            calls[hex(pc)] = dict(caller=hex(owner), end=hex(end), raw=raw.hex())
        return dict(calls=calls)
    if start != ROOT:
        if start == ACCOUNT:
            owner, end = 0x4357650, 0x43578d2
            sites = (0x4357748, 0x435785f)
            setup = bytes.fromhex("488dbb30030000")
            indirect = 0x3938007
        else:
            owner, end = ACCOUNT, 0x3938066
            sites = (0x3938053,)
            setup = bytes.fromhex("488d7c2418")
            indirect = 0x38f3c38
        require(image.fdes[owner] == end and image.read(indirect, 3, ".text").hex() == "ff5020",
                "caller and indirect drop slot")
        calls = {}
        for pc in sites:
            raw = image.read(pc-len(setup), len(setup)+5, ".text")
            require(raw == setup + bytes([0xe8]) + struct.pack("<i", start-pc-5), "map caller")
            calls[hex(pc)] = raw.hex()
        return dict(caller=hex(owner), end=hex(end), calls=calls, indirect=hex(indirect), slot=32)
    owner = 0x3ddb0e0
    require(image.fdes[owner] == 0x3ddb392, "caller FDE")
    calls = {}
    for pc, prefix, to in [(0x3ddb32e, "488dbc24b0000000", start),
                           (0x3ddb34a, "488d7c2460", start),
                           (0x3ddb35f, "488d7c2460", GUARD[2]),
                           (0x3ddb37f, "4c89f7", start)]:
        setup = bytes.fromhex(prefix)
        raw = image.read(pc-len(setup), len(setup)+5, ".text")
        require(raw == setup + bytes([0xe8]) + struct.pack("<i", to-pc-5), "caller path")
        calls[hex(pc)] = raw.hex()
    return dict(caller=hex(owner), end=hex(image.fdes[owner]), calls=calls)


def epoch_reference(image, dest):
    packet = HERE.parents[2] / "research/work-items/RE-008-alt-bridge-records"
    data = (packet / "census.json").read_bytes()
    require(digest(data) == "daca0f3769a48ebebcf8eb46df113c13fe90b6577fdb8c6b77138c876b16467a", "existing census")
    record = json.loads(data)["windows"][6]
    require(record["start"] == dest and record["end"] == image.fdes[dest] == dest+1277, "epoch FDE")
    at = record["offset"]
    src = (packet / "bodies.bin").read_bytes()[at:at+1277]
    code = image.read(dest, 1277, ".text")
    fields = record["relocations"]
    require(digest(src) == record["body_sha256"] and digest(code) == record["target_body_sha256"]
            and model.same(dict(body=src.hex(), fields=fields), code), "existing epoch comparison")
    inner = (4, 0x3909890)
    rows = (4, 0x452bde0)
    free = (9, 0x64df4a0)
    expected = [inner, free, inner, rows, rows, free, free, (2, 0x646ebc0),
                (9, 0x64df830), rows, free, (4, 0x63f0a50), (9, 0x64df4c0)]
    targets = {}
    for field, (kind, address) in zip(fields, expected, strict=True):
        off = field["offset"]
        require(field["type"] == kind and field["addend"] == -4 and
                dest + off + 4 + struct.unpack_from("<i", code, off)[0] == address, "epoch destination")
        if kind == 4 and address != 0x63f0a50:
            require(address in image.fdes, "inner FDE")
        targets[hex(off)] = hex(address)
    return dict(packet=packet.name, source_sha256=digest(src), targets=targets)


def check_helper(objects, unit, ref, dest, image, name):
    if dest == EPOCH[2]:
        if ref["st_shndx"] == "SHN_UNDEF":
            unit, ref = objects.globals[ref.name]
        body = objects.data(unit, ref["st_shndx"])
        target = image.read(dest, image.fdes[dest]-dest, ".text")
        require(len(body) == 571 and len(target) == 1277, "epoch mismatch")
        return dict(symbol=name, source_length=len(body), target_length=len(target),
                    source_sha256=digest(body), target_sha256=digest(target),
                    separate_build=epoch_reference(image, dest))
    row = visitor.helper(objects, unit, ref, dest, image)
    require("fields" in row and row["symbol"] == name, "helper")
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    unwrap = (9, "core::option::unwrap_failed", 0x64df830)
    expected = {
        GUARD[2]: [WALK, EPOCH, WALK],
        TAIL[2]: [FREE]*4 + [(2, "Location", 0x646ebc0), unwrap],
        SLOTS[2]: [FREE]*4 + [(2, "Location", 0x646ebc0), unwrap],
        CLEAN[2]: SITES[CLEAN[2]][1],
    }.get(dest, [FREE]*4 + [(2, "Location", 0x646ebc0), unwrap, (2, "Location", 0x646ec38), unwrap])
    relocs = unit["relocs"][ref["st_shndx"]]
    for field, (kind, role, address) in zip(row["fields"], expected, strict=True):
        require((field["kind"], field["destination"]) == (kind, hex(address)), "helper destination")
        field["symbol"] = role
        sym = unit["symbols"][relocs[field["offset"]]["r_info_sym"]]
        if kind == 2:
            n, at = sym["st_shndx"], sym["st_value"]
            data = objects.data(unit, n)[at:at+24]
            line, col = {0x646ebc0: (600, 48), 0x646ec38: (198, 39)}[address]
            require(data == image.read(address, 24) == struct.pack("<QQII", 0, 95, line, col),
                    "btree location")
            rel = unit["relocs"][n][at]
            require(rel["r_info_type"] == 1, "path relocation")
            path = unit["symbols"][rel["r_info_sym"]]
            start = path["st_value"] + rel["r_addend"]
            source = objects.data(unit, path["st_shndx"])[start:start+95]
            require(source == image.read(image.relative[address], 95)
                    and source.endswith(b"/alloc/src/collections/btree/navigate.rs"), "btree path")
            field.update(path=source.decode(), line=line, column=col)
        else:
            require(objects.names[objects.name(unit, sym)] == role, "helper symbol")
            if kind == 9:
                via = 0x1680c10 if address == unwrap[2] else GOT[address]
                require(image.relative[address] == via, "helper GOT")
                field["via_got"] = hex(via)
    return row


def compare(objects, image, frame, offset):
    start, end = frame["start"], frame["end"]
    symbol, expected = SITES[start]
    (unit, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and objects.names[s.name] == symbol]
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    code = image.read(start, end-start, ".text")
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    fields, helpers = [], {}
    free = set(range(len(body)))
    for (off, r), (kind, name, dest) in zip(sorted(unit["relocs"][sec].items()), expected, strict=True):
        ref = unit["symbols"][r["r_info_sym"]]
        require(objects.names[objects.name(unit, ref)] == name and
                (r["r_info_type"], r["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 9:
            require(image.relative[dest] == GOT[dest], "GOT binding")
            field["via_got"] = hex(GOT[dest])
        elif name == "_Unwind_Resume":
            elf = ELFFile(io.BytesIO(image.data))
            plt = elf.get_section_by_name(".plt")
            pos = dest-plt["sh_addr"]
            require(plt.data()[pos:pos+6] == b"\xff\x25"+struct.pack("<i", 0x64ee178-dest-6), "PLT")
            rel = elf.get_section_by_name(".rela.plt")
            entry, = [e for e in rel.iter_relocations() if e["r_offset"] == 0x64ee178]
            require(entry["r_info_type"] == 7 and
                    elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"]).name == name, "import")
        else:
            h = check_helper(objects, unit, ref, dest, image, name)
            helpers[hex(dest)] = h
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
    return body, dict(start=start, end=end, symbol=symbol, source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), context=context(image, start),
                      unwind=visitor.unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)


def check_control(directory, image, row):
    objects = model.Objects(directory / "objects")
    (unit, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and objects.names[s.name] == row["symbol"]]
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    start = row["start"]
    code = image.read(start, image.fdes[start] - start)
    if start != ROOT:
        require(len(body) == sym["st_size"] == len(code), "control length")
        offsets = sorted(unit["relocs"][sec])
        require(offsets == [r["offset"] for r in row["relocations"]], "control offsets")
        skip = {i for off in offsets for i in range(off, off+4)}
        diffs = [i for i in range(len(body)) if i not in skip and body[i] != code[i]]
        expected = {ACCOUNT: [149, 158, 162, 166], CLEAN[2]: [102, 111, 115, 119],
                    PAIR_ROOT: [134, 158]}[start]
        require(diffs == expected and all(body[i] == code[i]+8 for i in diffs), "moved field")
        print("moved field", hex(start), digest(body), "unmasked differences", diffs)
        return
    require(len(body) == sym["st_size"] == 123 and len(code) == 122, "control stride")
    require(body[48:66].hex() == "488b4c2410488d0c89488d3cc84883c760e8", "40-byte indexed load")
    print("40-byte epoch", digest(body), len(body), "vs", len(code))


def inspect(directory, image, frames):
    bodies, records = b"", []
    for start in SITES:
        objects = model.Objects(directory / {ROOT: "base", PAIR_ROOT: "pair"}.get(start, "map") / "objects")
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)

    parent, guard = records[2:]
    for addr in [ADVANCE[2], SLOTS[2]]:
        require(parent["helpers"][hex(addr)] == guard["helpers"][hex(addr)], "shared helper")
    require(parent["helpers"][hex(CLEAN[2])]["source_sha256"] == guard["source_body_sha256"],
            "same guard section")
    return bodies, records


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
    for b in args.builds:
        for row in rows:
            check_control(b / {ROOT: "bad", PAIR_ROOT: "shifted"}.get(row["start"], "moved"), image, row)
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
        for address, h in r["helpers"].items():
            print(address, "helper extent", h["source_length"], "/", h["target_length"], "qualified" if "fields" in h else "open")
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
