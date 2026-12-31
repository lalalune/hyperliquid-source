"""Static unlinked Rust comparison for the active owner projection at 0x4224130."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4224130, 0x42242B0
FILTER = 0x42302D0
CLEANUP = 0x42311A0
DYNAMIC = {
    0x64E8D10: (8, "", START),
    0x64E8D08: (8, "", 0x4224B30),
    0x64DF4A0: (8, "", 0x635DE30),
    0x64DF4C0: (8, "", 0x1680CAB),
    0x64EE178: (7, "_Unwind_Resume", 0),
    0x64E4F48: (8, "", 0x3C3F5A0),
    0x64DFB50: (6, "memcmp", 0),
    0x64E9330: (8, "", 0x36F7770),
}
# Compiler symbol, field and target expectations. Never passed to rustc.
FIELDS = [
    (0x22, 9, "active", 0x64e8d08),
    (0xf8, 4, "_ZN111_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter_nested..SpecFromIterNested$LT$T$C$I$GT$$GT$9from_iter17he37e423e926953a1E", 0x3daca10),
    (0x10a, 4, ".text._ZN5probe9from_rows17h14d17d82cb80fa2aE", 0x3cc5980),
    (0x13b, 4, "_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h6fc8fa97bfd86386E", 0x392cc20),
    (0x153, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x16e, 4, ".text._ZN4core3ptr76drop_in_place$LT$probe..map..L1Map$LT$$u5b$u8$u3b$$u20$20$u5d$$C$u64$GT$$GT$17h6c35c73724f804aaE", 0x42311a0),
    (0x176, 4, "_Unwind_Resume", 0x63f0a50),
    (0x17c, 9, "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup", 0x64df4c0),
]
CONSTRUCTOR_FIELDS = [
    (0x2f, 4, "_ZN5alloc3vec16Vec$LT$T$C$A$GT$8dedup_by17he5df81159f1a8964E", 0x3d99000),
    (0x69, 4, "_ZN136_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator$LT$$LP$K$C$V$RP$$GT$$GT$9from_iter17he4daf29ffa18b07eE", 0x3880db0),
    (0x9c, 4, "_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$9shrink_to17hcc7d1c50d1b13e35E", 0x4563680),
    (0xcf, 4, "_ZN4core5slice4sort6shared9smallsort25insertion_sort_shift_left17h5434cecb7fa62cb2E", 0x436ca80),
    (0xe2, 9, "_ZN4core5slice4sort6stable14driftsort_main17hea2648994717d109E", 0x64e9330),
    (0x115, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x11d, 4, "_Unwind_Resume", 0x63f0a50),
]
ADAPTER = "_ZN4core3ops8function5impls79_$LT$impl$u20$core..ops..function..FnMut$LT$A$GT$$u20$for$u20$$RF$mut$u20$F$GT$8call_mut17h5e92d62fe66eebe5E"
FOLD = "_ZN102_$LT$core..iter..adapters..map..Map$LT$I$C$F$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$8try_fold17hdd323ec5b45a12a4E"
FILTER_FIELDS = [
    (57, 9, "resolve", 0x64E4F48),
    (128, 9, "memcmp", 0x64DFB50),
    (263, 4, "_ZN4core3ptr41drop_in_place$LT$probe..layout..Error$GT$17h1beda24d57d3b74eE.llvm.17776758038283539271", 0x42320D0),
    (280, 4, "_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by17hfd2d57880974df97E", 0x4553FD0),
]
DROP_FIELDS = [(16, 4, *FIELDS[3][2:]), (34, 9, *FIELDS[4][2:])]
def extract(elf, section):
    code = elf.get_section_by_name(section)
    syms = elf.get_section_by_name(".symtab")
    fn, = syms.get_symbol_by_name(section.removeprefix(".text."))
    require(fn["st_info"]["type"] == "STT_FUNC" and fn["st_value"] == 0
            and fn["st_size"] == code.data_size and elf.get_section(fn["st_shndx"]).name == section,
            "object extent")
    fields = []
    for r in elf.get_section_by_name(".rela" + section).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        fields.append(dict(symbol=name, offset=r["r_offset"], kind=r["r_info_type"],
                           addend=r["r_addend"], width=4))
    return code.data(), fields


def build(path, variant=None):
    archive = path / "libprobe.rlib"
    flags = ["--cfg", variant] if variant else []
    subprocess.run(["rustc", "+1.95.0", "--crate-type=rlib", "--edition=2024", "-Copt-level=3",
                    "-Coverflow-checks=yes", "-Ccodegen-units=16", *flags, "probe.rs", "-o", archive],
                   check=True, cwd=HERE)
    names = {"project": "project", "filter": ADAPTER, "fold": FOLD,
             "collect": FIELDS[1][2], "construct": FIELDS[2][2], "tree": FIELDS[3][2],
             "cleanup": FIELDS[5][2]}
    objects = {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        elf = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, member])))
        for role, name in names.items():
            section = ".text." + name.removeprefix(".text.")
            if elf.get_section_by_name(section):
                require(role not in objects, "duplicate object")
                objects[role] = extract(elf, section)
    require(objects.keys() == names.keys(), "missing object")
    return objects


def check_consumers(objects):
    # The field projection lives in the iterator consumer, outside project.
    # Trace the compiled edges through Map::try_fold to the actual FnMut shim.
    _, collect = objects["collect"]
    fold, refs = objects["fold"]
    require([(r["offset"], r["kind"]) for r in collect if r["symbol"] == FOLD]
            == [(0x21, 4), (0x133, 4)], "collector calls")
    require(fold[0x70:0x74] == bytes.fromhex("488d4828") and
            fold[0x78:0x7c] == bytes.fromhex("488d5018") and
            fold[0x9d:0xa1] == bytes.fromhex("488b4a08"), "current stake")
    require(refs[-1] == dict(offset=0xbb, kind=4, addend=-4, width=4, symbol=ADAPTER), "adapter")
    code, refs = objects["construct"]
    require(bytes.fromhex("4883fa40") in code and all(
        any(name in r["symbol"] for r in refs) for name in
        ("dedup_by", "FromIterator", "shrink_to", "insertion_sort", "driftsort_main")),
        "map construction")
    tree, refs = objects["tree"]
    require(len(tree) == 845 and [r["offset"] for r in refs if r["symbol"] == "_rjem_sdallocx"]
            == [51, 690, 781, 824], "tree cleanup")


def check(start, source, fields, target, expected):
    require(len(source) == len(target), "extent")
    raw = compare(source, target, fields)
    require(raw["relocation_qualified"], "instructions")
    bindings = {}
    for r, (off, kind, name, address) in zip(fields, expected, strict=True):
        require((r["offset"], r["kind"], r["width"], r["addend"]) == (off, kind, 4, -4)
                and source[off:off+4] == bytes(4), "field")
        require(r["symbol"] == name, "symbol")
        dest = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(dest == address, "destination")
        require(bindings.setdefault(name, dest) == dest, "split binding")
    require(len(set(bindings.values())) == len(bindings), "alias")
    return dict(start=start, end=start + len(source), target_sha256=digest(target),
                source_body_sha256=digest(source), comparison=raw, bindings=bindings, relocations=fields)


def reject(call, reason):
    try:
        call()
    except ValueError as exc:
        require(str(exc) == reason, str(exc))
    else:
        raise ValueError(f"accepted {reason}")


def native(image):
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    require((fdes[START], fdes[FILTER], fdes[CLEANUP]) == (END, 0x4230408, 0x42311C7), "FDE")
    require(fdes[0x3CC5980] == 0x3CC5AA1 and fdes[0x392CC20] == 0x392CF6D, "consumer extent")
    sections = [elf.get_section_by_name(n) for n in (".text", ".plt")]

    def read(va, length):
        s, = [s for s in sections if s["sh_addr"] <= va and va + length <= s["sh_addr"] + s.data_size]
        pos = s["sh_offset"] + va - s["sh_addr"]
        return image[pos:pos+length]

    def edge(owner, site, opcode, dest):
        end = site + len(opcode) + 4
        require(owner <= site and end <= fdes[owner] and read(site, len(opcode)) == opcode
                and end + struct.unpack("<i", read(end-4, 4))[0] == dest
                and dest in (DYNAMIC if len(opcode) > 1 else fdes), f"edge {site:#x}")

    symbols = elf.get_section_by_name(".dynsym")
    slots = {}
    for section in (".rela.dyn", ".rela.plt"):
        for r in elf.get_section_by_name(section).iter_relocations():
            address = r["r_offset"]
            if address in DYNAMIC:
                require(address not in slots, "duplicate slot")
                slots[address] = (r["r_info_type"], symbols.get_symbol(r["r_info_sym"]).name, r["r_addend"])
    require(slots == DYNAMIC and all(a in fdes for k, _, a in slots.values() if k == 8), "dynamic binding")
    require(read(0x63F0A50, 2) == b"\xff\x25" and
            0x63F0A56 + struct.unpack("<i", read(0x63F0A52, 4))[0] == 0x64EE178, "PLT")
    edge(0x41F9720, 0x41F9822, b"\xff\x15", 0x64E8D10)
    edge(0x422C320, 0x422C3C0, b"\xff\x15", 0x64E8D08)
    edge(0x3DACA10, 0x3DACAD4, b"\xe8", FILTER)
    edge(0x3DACA10, 0x3DACCC1, b"\xff\x15", 0x64E4F48)
    edge(0x3DACA10, 0x3DACDDB, b"\xe8", 0x4553FD0)
    require(read(0x3DACA7E, 4) == bytes.fromhex("488d4828") and
            read(0x3DACA86, 4) == bytes.fromhex("488d5018") and
            read(0x3DACAAD, 4) == bytes.fromhex("488b4a08") and
            read(0x3DACC83, 4) == bytes.fromhex("4c8b7208"), "native projection")
    for site, dest in [(0x3CC59AE, 0x3D99000), (0x3CC59E8, 0x3880DB0),
                       (0x3CC5A1B, 0x4563680), (0x3CC5A4E, 0x436CA80)]:
        edge(0x3CC5980, site, b"\xe8", dest)
    edge(0x3CC5980, 0x3CC5A60, b"\xff\x15", 0x64E9330)
    require(read(0x3CC59BE, 4) == bytes.fromhex("4883fa40"), "promotion threshold")
    for off in (51, 690, 781, 824):
        addr = 0x392CC20 + off
        require(addr + 4 + struct.unpack("<i", read(addr, 4))[0] == 0x64DF4A0, "tree release")
    return read, slots


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact")
    print(HERE.name, SHA)
    read, slots = native(image)
    target = read(START, END-START)
    raw, record = HERE / "body.bin", HERE / "records.json"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            a.mkdir()
            b.mkdir()
            objects = build(a)
            require(objects == build(b), "independent builds")
            print("two fresh builds agree")
            check_consumers(objects)
            body, fields = objects["project"]
            bad = build(b, "wrong_stake")
            require(bad["project"] == (body, fields), "equal-code stake control")
            reject(lambda: check_consumers(bad), "current stake")
            print("minimum stake substitution rejected at try_fold +0x9d with identical project and RELA")
            altered, changed = build(b, "wrong_builder")["project"]
            require(altered == body, "equal-code builder control")
            reject(lambda: check(START, altered, changed, target, FIELDS), "symbol")
            print("wrong builder rejected with identical project bytes")
        consumers = {role: dict(size=len(code), sha256=digest(code))
                     for role, (code, _) in objects.items()}
    else:
        saved = json.loads(record.read_text())
        consumers = saved["consumer_objects"]
        body, fields = raw.read_bytes(), saved["relocations"]
        objects = {role: (bytes.fromhex(saved[role]["object_hex"]), saved[role]["relocations"])
                   for role in ("filter", "cleanup", "construct")}
    result = check(START, body, fields, target, FIELDS)
    for role, start, size, expected in [("filter", FILTER, 312, FILTER_FIELDS),
                                        ("cleanup", CLEANUP, 39, DROP_FIELDS),
                                        ("construct", 0x3CC5980, 289, CONSTRUCTOR_FIELDS)]:
        code, refs = objects[role]
        result[role] = check(start, code, refs, read(start, size), expected)
        result[role]["object_hex"] = code.hex()
        print("call boundary", role, hex(start), size, "bytes, zero non-relocation differences")
    bindings = {}
    for item in (result, result["filter"], result["cleanup"], result["construct"]):
        for name, address in item["bindings"].items():
            require(bindings.setdefault(name, address) == address, "inconsistent destination")
    require(len(set(bindings.values())) == len(bindings), "symbol collision")
    print(len(bindings), "distinct bindings including call boundaries")
    for i, row in enumerate(fields):
        corrupt = bytearray(target)
        corrupt[row["offset"]] ^= 1
        reject(lambda: check(START, body, fields, corrupt, FIELDS), "destination")
        swapped = [dict(r) for r in fields]
        swapped[i]["symbol"] = fields[i ^ 1]["symbol"]
        reject(lambda: check(START, body, swapped, target, FIELDS), "symbol")
    reject(lambda: check(START, bytes([body[0]^1])+body[1:], fields, target, FIELDS), "instructions")
    print("rejected opcode flip and all eight displacement and symbol changes")
    result.update(node115_sha256=SHA, dynamic=slots, consumer_objects=consumers, inputs={
        p.name: digest(p.read_bytes()) for p in (HERE/"probe.rs", HERE/"allocator.rs",
        ROOT/"src/node115-base/src/l1_map.rs", HERE.parent/"RE-012-node115-home-node-gate/model/l1/src/lib.rs")})
    data = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        raw.write_bytes(body)
        record.write_text(data)
    require(raw.read_bytes() == body and record.read_text() == data, "packet drift")
    print(hex(START), hex(END), result["comparison"])


if __name__ == "__main__":
    main()
