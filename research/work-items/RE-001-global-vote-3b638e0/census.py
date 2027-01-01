"""RE-001 #3906. Global vote cleanup and switch. See README for comparison scope."""
import argparse
import capstone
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
WINDOW_PREFIX = "node115-core-global-vote-"
DROP = "core::ptr::drop_in_place::<"
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}


START, END, TABLE = 0x3b638e0, 0x3b63c0b, 0x7ae248
ROOT = DROP + "state::action::VoteGlobalAction>"
ACT = "state::action::"
TEXT = ACT+"Text"
INDEX = ACT+"Index"
OPTION = f"core::option::Option<{TEXT}>"
BTREE = ("<alloc::collections::btree::map::BTreeMap<u32, alloc::collections::btree::set_val::SetValZST>"
         " as core::ops::drop::Drop>::drop")


def action(name, address):
    return (4, DROP + ACT + name + ">", address)


def mapping(key, value, address):
    return (4, DROP + f"state::l1_map::L1Map<{key}, {value}>>", address)


def changes(key, address):
    return action(f"UnvalidatedMap<{key}, {ACT}UnvalidatedReferenceOracleConfigChange>", address)


SPOT = changes(INDEX, 0x3b61020)
EXPECTED = [
    (2, "switch", TABLE), mapping(TEXT, TEXT, 0x3b614f0), FREE, mapping("base_types::Address", "bool", 0x3b5f460),
    mapping(TEXT, "bool", 0x3b60270), FREE, mapping(INDEX, "bool", 0x3b5ffe0),
    mapping(ACT+"PerpCoin", OPTION, 0x3b61af0), action("OutcomeDeployOperation", 0x3b642a0),
    action("TokenChange", 0x3b64630), (4, BTREE, 0x3930d60), action("RawMarginTable", 0x3b64700),
    action("VaultChange", 0x3b628c0), action("CValidatorAction", 0x3b62bc0), mapping(TEXT, "u8", 0x3b60080),
    action("SetUsdcEvmContract", 0x3b63d40), mapping(TEXT, "u32", 0x3b61900), action("RegisterAsset", 0x3b60460),
    action("SetBole", 0x3b62270), FREE, changes(ACT+"Unvalidated<state::action::PerpCoin>", 0x3b611d0),
    SPOT, mapping(TEXT, OPTION, 0x3b61830), mapping(TEXT, "u64", 0x3b60df0),
    action("ValidatorL1VoteAction", 0x3b64930), mapping(ACT+"Hash", "bool", 0x3b5f3b0),
    FREE, FREE, FREE, SPOT, RESUME, PANIC]


def context(image, start):
    for parent in (0x3aa8880, 0x3aa8c90):
        require(parent in image.fdes, "caller FDE missing")
    calls = {}
    for parent in (0x3aa8880, 0x3aa8c90):
        require(image.fdes[parent] == parent + 0x40f, "caller FDE")
        for delta in (0x3c5, 0x3ed):
            pc = parent + delta
            raw = image.read(pc-8, 13, ".text")
            require(raw == bytes.fromhex("488dbc2490000000e8")+struct.pack("<i", start-pc-5), "caller")
            calls[hex(pc)] = dict(parent=hex(parent), end=hex(image.fdes[parent]), raw=raw.hex())
    return calls


def dispatch(objects, unit, sym, ref, image, code):
    section = ref["st_shndx"]
    require(ref["st_value"] == 0 and unit["elf"].get_section(section).name == ".rodata."+sym.name,
            "table symbol")
    data = objects.data(unit, section)
    target = image.read(TABLE, 440, ".rodata")
    require(data == bytes(440), "switch extent")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(decoder.disasm(code, START))
    require(sum(i.size for i in instructions) == len(code), "instruction coverage")
    boundaries = {i.address for i in instructions}
    relative = []
    for offset, rel in sorted(unit["relocs"][section].items()):
        symbol = unit["symbols"][rel["r_info_sym"]]
        require(rel["r_info_type"] == 2 and symbol["st_shndx"] == sym["st_shndx"] and
                symbol["st_value"] == 0 and offset == len(relative)*4, "table relocation")
        delta = rel["r_addend"]-offset
        require(START+delta in boundaries, "case destination")
        relative.append(delta)
    require(len(relative) == 110 and len(set(relative)) == 31, "case count")
    placed = b"".join(struct.pack("<i", START+delta-TABLE) for delta in relative)

    def accepts(data):
        return len(data) == 440 and [TABLE+v-START for v in struct.unpack("<110i", data)] == relative

    require(placed == target and accepts(target), "table bytes")
    for i in range(len(relative)):
        mutated = bytearray(target)
        other = next(delta for delta in relative if delta != relative[i])
        struct.pack_into("<i", mutated, 4*i, START+other-TABLE)
        require(not accepts(mutated), "case redirected to another valid block")
    return dict(base=hex(TABLE), deltas=relative, raw_target=target.hex(), source=data.hex())


def helper(objects, unit, ref, dest, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    if ref["st_info"]["type"] == "STT_SECTION":
        ref, = [s for s in unit["symbols"] if s["st_shndx"] == sec and
                s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    body = objects.data(unit, sec)
    target = image.read(dest, image.fdes[dest]-dest, ".text")
    require(ref["st_value"] == 0 and ref["st_size"] == len(body), "helper extent")
    offsets = sorted(unit["relocs"].get(sec, {}))
    mask = {i for off in offsets for i in range(off, off+4)}
    require(all(unit["relocs"][sec][off]["r_info_type"] in (2, 4, 9) and
                unit["relocs"][sec][off]["r_addend"] == -4 and body[off:off+4] == bytes(4) for off in offsets)
            and len(mask) == 4*len(offsets), "helper fields")
    unequal = [i for i, (a, b) in enumerate(zip(body, target)) if i not in mask and a != b]
    match = len(body) == len(target) and not unequal
    return dict(symbol=objects.names[ref.name], start=dest, end=image.fdes[dest],
                source=body.hex(), raw_target=target.hex(), offsets=offsets,
                object_length=len(body), differing=len(unequal), same_outside=match)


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
            source_kind="Rust 1.95.0 core drop glue, VoteGlobalAction with 110 checked switch entries",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def unwind(unit, sym, image, frame):
    section = unit["elf"].get_section_by_name
    rels = {r["r_offset"]: r for r in section(".rela.eh_frame").iter_relocations()}
    at, = [i for i, r in rels.items() if unit["symbols"][r["r_info_sym"]]["st_shndx"] == sym["st_shndx"]]
    data = section(".eh_frame").data()
    n = 4 + struct.unpack_from("<I", data, at-8)[0]
    src = data[at-8:at-8+n]
    size = 4 + struct.unpack("<I", image.read(frame["fde"], 4, ".eh_frame"))[0]
    dst = image.read(frame["fde"], size, ".eh_frame")
    extra = n-size
    print(hex(frame["start"]), "object and ELF FDE lengths", n, size)
    require(extra == 0 and len(src) == n, "FDE lengths")
    require(src[12:17] == dst[12:17] == struct.pack("<IB", sym["st_size"], 4), "range and augmentation")
    require(src[21:] == dst[21:] + bytes(extra), "CFI and trailing DW_CFA_nop")
    lsda = section(".gcc_except_table." + sym.name)
    require(not section(".rela" + lsda.name) and lsda.data() ==
            image.read(frame["lsda"], len(lsda.data()), ".gcc_except_table"), "LSDA")
    for pos, target in [(at, sym["st_shndx"]), (at+9, unit["elf"].get_section_index(lsda.name))]:
        rel = rels[pos]
        require(rel["r_info_type"] == 2 and rel["r_addend"] == 0 and
                unit["symbols"][rel["r_info_sym"]]["st_shndx"] == target, "FDE relocation")
    return dict(frame, object_fde=src.hex(), target_fde=dst.hex(),
                extra_object_nops=extra, lsda_bytes=lsda.data().hex())


def compare(objects, image, frame, offset):
    start, end = frame["start"], frame["end"]
    symbol, expected = ROOT, EXPECTED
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
            field["dispatch"] = dispatch(objects, unit, sym, ref, image, code)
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
            h = helper(objects, unit, ref, dest, image)
            require(h["symbol"] == name, "local call binding")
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
                      unwind=unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "global" / "objects")
    body, record = compare(objects, image, frames[START], 0)
    baseline = model.Objects(directory / "control" / "objects")
    (unit, sym), = [(f, s) for f in baseline.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and baseline.names[s.name] == ROOT]
    wrong = baseline.data(unit, sym["st_shndx"])
    require(len(wrong) == sym["st_size"] == 779, "control")
    return body, [record], dict(source=wrong.hex(), length=len(wrong))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] == START and f["end"] == END}
    body, rows, control = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows, control), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows, control=control)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    row, = rows
    print(hex(START), hex(END), "FDE", hex(row["unwind"]["fde"]), "raw", row["raw_equal"], "/", len(body),
          "outside", row["outside"], "LSDA", len(row["unwind"]["lsda_bytes"])//2, "control", control["length"])
    for addr, h in row["helpers"].items():
        print(addr, h["object_length"], "vs", h["end"]-h["start"], "equal outside fields", h["same_outside"])
    print("PASS cases, parents, operands, CFI, LSDA, flips, shifts, lengths, Rust control")


if __name__ == "__main__":
    main()
