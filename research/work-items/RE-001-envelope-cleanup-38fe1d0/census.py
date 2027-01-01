"""RE-001 #3906. Envelope cleanup. Comparator adapted from RE-001-core-adapters-38ed080."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "visitor", HERE.parent / "RE-001-map-evm-state-378eb40/census.py")
visitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitor)
model, require, digest = visitor.model, visitor.require, visitor.digest
WINDOW_PREFIX = "node115-core-envelope-cleanup-"
START = 0x38fe1d0
SYMBOL = ("core::ptr::drop_in_place::<(u128, alloy_consensus::transaction::envelope::"
          "EthereumTxEnvelope<alloy_consensus::transaction::eip4844::TxEip4844>)>")
PANIC = [(2, "Once message", 0x7a1742), (2, "Location", 0x646edc0),
         (9, "core::panicking::panic_fmt", 0x64df6b8)]
CLEANUP = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
SITES = {START: (SYMBOL, [(2, "switch", 0x79eb38)] + [visitor.FREE]*10
                 + PANIC + (PANIC + [CLEANUP])*4 + [visitor.RESUME] + PANIC + [CLEANUP])}
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30, 0x64df6b8: 0x1680e80}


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
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop glue, Alloy 2.1.1 EthereumTxEnvelope and representative 16-byte prefix",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def context(image, start):
    out = []
    for caller, pc, stride in [(0x389fb50, 0x389fda5, 0x389fd68), (0x38afc60, 0x38afdee, 0x38afdbf),
                               (0x38b2070, 0x38b22d7, 0x38b22a9)]:
        require(caller < stride < pc < image.fdes[caller]-4, "caller extent")
        raw = image.read(stride, pc+5-stride, ".text")
        require(raw[:7] == bytes.fromhex("4869f060010000") and
                raw[-5:] == b"\xe8"+struct.pack("<i", start-pc-5), "352-byte stride and call")
        out.append(dict(caller=hex(caller), end=hex(image.fdes[caller]), pc=hex(pc),
                        stride=hex(stride), raw=raw.hex()))
    return out


def location(objects, unit, ref, address, image):
    n, at = ref["st_shndx"], ref["st_value"]
    obj = objects.data(unit, n)[at:at+24]
    target = image.read(address, 24)
    require(obj[8:] == target[8:] == struct.pack("<QII", 86, 91, 18), "Location")
    rel = unit["relocs"][n][at]
    require(rel["r_info_type"] == 1, "path relocation")
    path = unit["symbols"][rel["r_info_sym"]]
    start = path["st_value"] + rel["r_addend"]
    source = objects.data(unit, path["st_shndx"])[start:start+86]
    require(source == image.read(image.relative[address], 86)
            and source.endswith(b"/std/src/sys/sync/once/futex.rs"), "Once path")
    return dict(path=source.decode(), line=91, column=18, raw=target.hex())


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
    fields = []
    free = set(range(len(body)))
    for (off, r), (kind, name, dest) in zip(sorted(unit["relocs"][sec].items()), expected, strict=True):
        ref = unit["symbols"][r["r_info_sym"]]
        require((kind == 2 or objects.names[objects.name(unit, ref)] == name) and
                (r["r_info_type"], r["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 2:
            if name == "switch":
                table = objects.constant(unit, ref, -4, sec)["table"]
                raw = image.read(dest, 16, ".rodata")
                entries = [dest+n-start for n, in struct.iter_unpack("<i", raw)]
                require(table == entries == [41, 412, 83, 237], "four signed offsets")
                field.update(relative_to_function=table, target_table=raw.hex())
            elif name == "Once message":
                raw = bytes.fromhex(objects.constant(unit, ref, -4, sec)["bytes"])
                require(raw == image.read(dest, 60, ".rodata") ==
                        b"internal error: entered unreachable code: invalid Once state", "panic text")
                field.update(message=raw.decode())
            else:
                field.update(location(objects, unit, ref, dest, image))
        elif kind == 9:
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
            raise ValueError("unexpected reference")
        fields.append(field)

    def accepts(data):
        return model.same(dict(body=body.hex(), fields=fields), data) and all(
            start + f["offset"] + 4 + struct.unpack_from("<i", data, f["offset"])[0]
            == int(f["destination"], 16) for f in fields)

    indirect = [i for i in range(len(code)) if code.startswith(bytes.fromhex("ff5020"), i)]
    require(indirect == [0x39, 0xd3, 0x182, 0x213, 0x2c9], "five payload drop slots")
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
                      unwind=visitor.unwind(unit, sym, image, frame), relocations=fields, indirect=indirect)


def check_control(directory, image, row):
    objects = model.Objects(directory / "objects")
    (unit, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and objects.names[s.name] == row["symbol"]]
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    require(len(body) == sym["st_size"] == 1052 and row["end"]-START == 1056, "negative extent")
    print("One CGU", digest(body), len(body), "unequal extent")


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--control", type=Path)
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
    if args.control:
        check_control(args.control, image, rows[0])
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
