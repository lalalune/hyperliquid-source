"""RE-001 #3906. Vote cleanup. Comparator adapted from RE-001-core-adapters-38ed080."""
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
WINDOW_PREFIX = "node115-core-vote-cleanup-"
START = 0x38fa3f0
DROP = "core::ptr::drop_in_place::<"
A = "vote::action::"
TEXT = A + "Text"
OPTION = "core::option::Option<" + TEXT + ">"
COIN = A + "PerpCoin"
INDEX = A + "Index"
FREE = visitor.FREE


def action(name, dest):
    return (4, DROP + A + name + ">", dest)


def l1(key, val, dest):
    return (4, DROP + f"vote::l1_map::L1Map<{key}, {val}>>", dest)


def oracle(key, dest):
    return action(f"UnvalidatedMap<{key}, {A}UnvalidatedReferenceOracleConfigChange>", dest)


SITES = {START: (DROP + A + "VoteGlobalAction>", [
    (2, "vote switch", 0x79e920), FREE, l1(TEXT, TEXT, 0x38f35f0), l1(TEXT, "bool", 0x38eff00),
    l1("base_types::Address", "bool", 0x38ec7b0), FREE, l1(INDEX, "bool", 0x38efed0),
    l1(COIN, OPTION, 0x38f4840), action("OutcomeDeployOperation", 0x38fc140),
    action("TokenChange", 0x38fc850), action("RawMarginTable", 0x38fca60),
    action("VaultChange", 0x38fa190), action("CValidatorAction", 0x38fa360),
    l1(TEXT, "u32", 0x38f4510), action("SetUsdcEvmContract", 0x38fb0b0),
    action("RegisterAsset", 0x38fb720), action("SetBole", 0x38f9ab0),
    (4, "<alloc::collections::btree::map::BTreeMap<u32, alloc::collections::btree::set_val::SetValZST>"
     " as core::ops::drop::Drop>::drop", 0x3930d60), l1(TEXT, "u64", 0x38f2010), FREE,
    oracle(f"{A}Unvalidated<{COIN}>", 0x38f2ba0), oracle(INDEX, 0x38f2330), l1(TEXT, OPTION, 0x38f4330),
    action("ValidatorL1VoteAction", 0x38fce20), l1(A + "Hash", "bool", 0x38ec210), FREE, FREE, FREE,
    oracle(INDEX, 0x38f2330), visitor.RESUME, (9, "core::panicking::panic_in_cleanup", 0x64df4c0)])}
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}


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
            source_kind="Rust 1.95.0 core drop glue, alt-vote-ordering with representative shared byte map",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def context(image, start):
    calls = []
    for caller, pc in [(0x38f1a00, 0x38f1a13), (0x38f58d0, 0x38f591e), (0x3933320, 0x39333be)]:
        require(caller <= pc < image.fdes[caller]-4, "caller extent")
        raw = image.read(pc-25 if pc-caller >= 25 else caller, min(25, pc-caller)+5, ".text")
        require(raw[-5:] == b"\xe8"+struct.pack("<i", start-pc-5), "call")
        calls.append(dict(caller=hex(caller), end=hex(image.fdes[caller]), pc=hex(pc), raw=raw.hex()))
    require(image.read(0x38f1a08, 8).hex() == "813f860000007408", "skip tag")
    require(image.read(0x38f5905, 7).hex() == "4969cff0000000", "240-byte stride")
    return calls


def switch(objects, unit, sym, ref):
    table = objects.constant(unit, ref, -4, sym["st_shndx"])["table"]
    require(len(table) == 110 and all(0 <= x < sym["st_size"] for x in table), "switch extent")
    return table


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
        require((kind == 2 or objects.names[objects.name(unit, ref)] == name) and
                (r["r_info_type"], r["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 2:
            table = switch(objects, unit, sym, ref)
            raw = image.read(dest, 440, ".rodata")
            require(table == [dest + n - start for n, in struct.iter_unpack("<i", raw)], "110 cases")
            require(table[8] == table[12] == table[14] == 108 and table[94] == 514, "shared arm")
            field.update(relative_to_function=table, target_table=raw.hex())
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
            source, callee = ((unit, ref) if ref["st_shndx"] != "SHN_UNDEF"
                              else objects.globals[ref.name])
            helper = objects.data(source, callee["st_shndx"])
            target = image.read(dest, image.fdes[dest]-dest, ".text")
            h = dict(symbol=name, source_length=len(helper), target_length=len(target),
                     source_sha256=digest(helper), target_sha256=digest(target))
            if len(helper) == len(target):
                sites = source["relocs"].get(callee["st_shndx"], {})
                require(all(r["r_info_type"] in (2, 4, 9) for r in sites.values()), "helper mask")
                mask = {i for off in sites for i in range(off, off+4)}
                h.update(raw_equal=sum(a == b for a, b in zip(helper, target)),
                         offsets=sorted(sites), outside_differences=sum(
                             a != b and i not in mask for i, (a, b) in enumerate(zip(helper, target))))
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
    require(len(body) == sym["st_size"] == 788 and row["end"]-START == 772, "negative extent")
    rel = unit["relocs"][sec][33]
    table = switch(objects, unit, sym, unit["symbols"][rel["r_info_sym"]])
    require(table[8] != table[12] == table[14], "unmerged byte map")
    print("Separate u8 model", digest(body), len(body), "offsets 8/12/14", table[8], table[12], table[14])


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    return bodies, records


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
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
        for address, h in r["helpers"].items():
            print(address, "helper extent", h["source_length"], "/", h["target_length"],
                  "outside differences", h.get("outside_differences", "unaligned"))
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
