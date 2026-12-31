"""Static #3921 Slice C response ownership comparisons."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Replay the original response table and LSDA analysis on the authenticated input.
helpers = runpy.run_path(str(HERE.parent / "RE-012-i3921-info-api-settlement-drops-115/verify.py"))
read, resolve, require = (helpers[k] for k in ("read", "resolve", "require"))
NODE, SHA, BUILD = (helpers[k] for k in ("NODE", "SHA", "BUILD"))
FREE = 0x64DF4A0
TREE = 0x2F0E190
NEXT = 0x2F0AC40
VAULTS = 0x2EE7B40
DEX = 0x2EE8150
TABLE_TREE = 0x2F0D370
TABLE_RING = 0x2EE1BB0
CHILDREN = 0x2F0C9D0
SUMMARY = 0x2EE8420
RESUME = 0x63F0A50
PANIC = 0x64DF4C0
# (Response slot, direct cleanup, compared function, relocation destinations)
DROPS = {
    "Health": (39, 0x2F02B40, 0x2F02B40, [TREE, FREE]),
    "DeployState": (23, 0x2F02E80, 0x2EE8750, [FREE] * 7),
    "Web": (2, 0x2F02990, 0x2F02990, [DEX, FREE, DEX, FREE, RESUME, PANIC]),
    "Dex": (2, 0x2F02990, DEX, [NEXT, FREE, NEXT, FREE, FREE, VAULTS, RESUME]),
    "PerpMeta": (3, 0x2F02B70, 0x2F02B70,
                 [FREE, FREE, TABLE_TREE, TABLE_RING, FREE, FREE, RESUME]),
    "Summaries": (15, 0x2F03CA0, 0x2F03CA0,
                  [FREE, CHILDREN, FREE, SUMMARY, FREE, RESUME, PANIC]),
    "Summary": (15, 0x2F03CA0, SUMMARY, [FREE, CHILDREN]),
}
# FDE start, instruction offset, direct callee
EDGES = [
    (0x2EFDA40, 0x51, 0x2F18910),
    (0x2F18910, 0x4E, 0x2EC9BD0),
    (0x2EC9BD0, 0xDC, 0x2F186B0),
    (0x2EC9BD0, 0x126, 0x2F186B0),
    (0x2F18910, 0x82, 0x2EC6470),
    (0x2EC6470, 0x164, 0x2EB8DD0),
    (0x2EB8DD0, 0x56B, 0x2F13B90),
    (0x2EB8DD0, 0x83F, 0x2F13B90),
    (0x2F13B90, 0x74, 0x2EC53C0),
    (0x2EC53C0, 0xDC, 0x2F13A70),
    (0x2EF7330, 0x51, 0x2EB9880),
    (0x2EB9880, 0x41, 0x2ED7B10),
    (0x2EB9880, 0x86, 0x2ED7B10),
    (0x2ED7B10, 0x11A, 0x2ED9040),
    (0x2ED9040, 0x14, 0x2EC0590),
    (0x2EC0590, 0xBA, 0x2ED8C30),
    (0x2ED8C30, 0x150, 0x2EC9560),
    (0x2EC9560, 0xBA, 0x2ED8660),
    (0x2ED8660, 0x41, 0x2EC1B70),
    (0x2EC1B70, 0x21D, 0x2EDE1B0),
    (0x2EC1B70, 0x384, 0x2EDE1B0),
    (0x2EF58E0, 0x51, 0x2F134B0),
    (0x2F134B0, 0x74, 0x2EC0FF0),
    (0x2EC0FF0, 0xDC, 0x2F13010),
    (0x2EC0FF0, 0x126, 0x2F13010),
    (0x2F13010, 0x95, 0x2EC6DF0),
    (0x2F13010, 0xBF, 0x2EC1690),
    (0x2EC1690, 0xDC, 0x2ED8B10),
    (0x2EC1690, 0x126, 0x2ED8B10),
    (0x2EF89B0, 0x51, 0x2F05E40),
    (0x2F05E40, 0x4C, 0x2EC1280),
    (0x2EC1280, 0xDC, 0x2F05F60),
    (0x2EC1280, 0x126, 0x2F05F60),
    (0x2F05F60, 0x7D, 0x2EBCD40),
    (0x2F05F60, 0xAE, 0x2EBB1B0),
    (0x2F05F60, 0xF6, 0x2F07120),
    (0x2F05F60, 0x182, 0x2EBC990),
    (0x2F05F60, 0x199, 0x2F07160),
    (0x2F05F60, 0x1AC, 0x2F07220),
    (0x2F05F60, 0x1C5, 0x2F071A0),
    (0x2F02E80, 0x30, 0x2EE8750),
    (0x2F02E80, 0x90, 0x2EE8750),
    (0x2EF5180, 0x51, 0x2F0FD90),
    (0x2F0FD90, 0x4C, 0x2EBF8B0),
    (0x2EBF8B0, 0x164, 0x2EAE410),
    (0x2EAE410, 0x576, 0x2F0F940),
    (0x2F0F940, 0x4B, 0x2EBEF70),
    (0x2F0F940, 0x74, 0x2EBEF70),
    (0x2EBEF70, 0xB5, 0x2F0FC70),
]


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(control=False):
    found = {}
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        path = Path(tmp)
        src = (HERE / "src/main.rs").read_text()
        if control:
            src = src.replace("pub value: f64,", "pub value: [f64; 3],")
            src = src.replace("existing: Vec<[u64; 2]>", "existing: Vec<[u64; 4]>")
            src = src.replace("user: [u64; 10]", "user: [u64; 11]")
            src = src.replace("address: [u8; 20]", "address: [u8; 28]")
            src = src.replace("extra: [u64; 2]", "extra: [u64; 3]")
            src = src.replace("vault: [u8; 20]", "vault: [u8; 28]")
            src = src.replace("    Normal,", "    Normal, Other,")
        (path / "src").mkdir()
        (path / "src/main.rs").write_text(src)
        subprocess.run(BUILD, cwd=path, check=True)
        for obj in (path / "objects").glob("*.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                for name in DROPS:
                    if not sym["st_size"] or f"drop_in_place$LT$probe..{name}$GT$" not in sym.name:
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    require(name not in found and section.name == ".text." + sym.name
                            and sym["st_value"] == 0 and sym["st_size"] == section.data_size,
                            "ambiguous or partial drop")
                    rela = elf.get_section_by_name(".rela" + section.name)
                    require(rela["sh_info"] == sym["st_shndx"], "wrong section")
                    entries = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                    addend=r["r_addend"], symbol=table.get_symbol(r["r_info_sym"]).name)
                               for r in rela.iter_relocations()]
                    found[name] = dict(symbol=sym.name, body=section.data().hex(), entries=entries)
    require(found.keys() == DROPS.keys(), "missing drop")
    return found


def compare(name, obj, raw, bindings):
    _, _, start, expected = DROPS[name]
    body = bytes.fromhex(obj["body"])
    require(len(body) == len(raw), "extent")
    mask, relocs = set(), []
    for i, (row, target) in enumerate(zip(obj["entries"], expected, strict=True)):
        off, symbol = row["offset"], row["symbol"]
        field = set(range(off, off+4))
        require(row["addend"] == -4 and row["width"] == 4 and off >= 2
                and not mask & field and body[off:off+4] == bytes(4), "operand")
        mask.update(field)
        if target == FREE:
            op = b"\xff\x25" if i == len(expected) - 1 or (name == "Web" and i == 1) else b"\xff\x15"
            if name == "PerpMeta":
                op = {0: b"\x4c\x8b\x2d", 1: b"\xff\x15", 4: b"\xff\x25", 5: b"\xff\x15"}[i]
            if name == "Summaries":
                op = {0: b"\x4c\x8b\x25", 2: b"\xff\x25", 4: b"\xff\x15"}[i]
            if name == "Dex":
                op = {1: b"\x4c\x8b\x25", 3: b"\x4c\x8b\x2d", 4: b"\xff\x25"}[i]
            require(row["kind"] == 9 and symbol == "sdallocx" and body[off-len(op):off] == op,
                    "deallocator")
        elif target == PANIC:
            require(row["kind"] == 9 and symbol.endswith("16panic_in_cleanup")
                    and body[off-2:off] == b"\xff\x15", "cleanup abort")
        elif target in (DEX, NEXT, VAULTS, RESUME, TABLE_RING, SUMMARY):
            require(row["kind"] == 4 and body[off-1] == 0xE8, "direct call")
            if target == SUMMARY:
                require("drop_in_place$LT$probe..Summary$GT$" in symbol, "summary drop")
            if target == TABLE_RING:
                require("vec_deque..VecDeque" in symbol and "Drop$GT$4drop17h" in symbol,
                        "margin table deque")
            if target == DEX:
                require("drop_in_place$LT$probe..Dex$GT$" in symbol, "dex drop")
            if target == NEXT:
                require("btree3map25IntoIter" in symbol and "10dying_next17h" in symbol, "iterator")
            if target == VAULTS:
                require("drop_in_place$LT$alloc..vec..Vec$LT$probe..Vault$GT$$GT$" in symbol,
                        "vault vector")
            if target == RESUME:
                require(symbol == "_Unwind_Resume", "resume")
        else:
            branch = 0xE8 if name == "Summaries" else 0xE9
            require(target in (TREE, TABLE_TREE, CHILDREN) and row["kind"] == 4 and "btree..map..BTreeMap" in symbol
                    and "Drop$GT$4drop17h" in symbol and body[off-1] == branch, "tree drop")
        require(resolve(raw, off, start) == target, "redirected call")
        require(bindings.setdefault(symbol, target) == target
                and len(set(bindings.values())) == len(bindings), "non-bijective binding")
        relocs.append({k: row[k] for k in ("offset", "width", "kind", "addend")})
    diffs = [i for i, (a, b) in enumerate(zip(body, raw)) if a != b]
    require(set(diffs) <= mask, "instruction change")
    return dict(name=name, start=start, end=start+len(body), target_sha256=sha(raw),
                source_body_sha256=sha(body), raw_diff_offsets=diffs, non_reloc_diffs=0,
                relocations=relocs)


def nested_cleanup(elf, fdes):
    """Check that iterator and row calls actually select the observed pads."""
    section = elf.get_section_by_name(".gcc_except_table")
    # Call offset, landing pad offset and action index.
    expected = {
        0x2F02B70: [(0x8A, 0xB7, 0)],
        0x2F03CA0: [(0x56, 0x91, 0), (0xAC, 0xD5, 1)],
        DEX: [(0x69, 0x144, 0), (0xBA, 0x146, 0)],
        0x2F02990: [(0x2D, 0x6C, 0), (0x7D, 0xA7, 1)],
        0x2F02E80: [(0x30, 0x72, 0), (0x90, 0xBD, 1)],
    }
    tables = []
    for base, sites in expected.items():
        address = fdes[base]["lsda"]
        desc = helpers["decode_lsda"](section.data(), address, section["sh_addr"])
        require(desc["header"]["lpstart_encoding"] == 255, "landing pad base")
        for off, pad, action in sites:
            row, = [r for r in desc["call_sites"]
                    if 0 <= off - r["start_offset"] <= r["byte_length"] - 5]
            require(int(row["landing_pad"], 16) == pad and row["action"] == action,
                    "nested cleanup")
        tables.append(dict(start=base, lsda=address, calls=desc["call_sites"]))
    return tables


def coverage(arms):
    """Report current registry coverage of the direct pairs, including shared code."""
    drops = {arm["drop"]: arm["length"] for arm in arms if "drop" in arm}
    require(len(drops) == 34 and sum(drops.values()) == 6973, "direct pair inventory")
    index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    registered = set()
    for path in [None, *index["shards"]]:
        shard = json.loads((ROOT / path).read_bytes()) if path else index
        for row in shard["windows"]:
            start = row["start"]
            if row["target"] != "node115" or start not in drops:
                continue
            if row["end"] == start + drops[start] and row.get("comparison_mode") != "extent-mismatch":
                require(start not in registered, "duplicate direct drop")
                registered.add(start)
    print("Registered direct pairs (includes dependencies):", len(registered),
          sum(drops[a] for a in registered), "bytes")
    for start in sorted(drops.keys() - registered):
        print("Open direct pair", hex(start), drops[start], "bytes")


def verify(objects, report=False):
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "artifact digest")
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f for f in helpers["eh_frame_records"](data)[1]}
    dyn = elf.get_section_by_name(".rela.dyn").data()
    require([(r, a) for p, r, a in struct.iter_unpack("<QQq", dyn) if p == FREE]
            == [(8, 0x635DE30)] and TREE in fdes, "helper binding")
    require([(r, a) for p, r, a in struct.iter_unpack("<QQq", dyn) if p == PANIC]
            == [(8, 0x1680CAB)], "panic slot")
    panic = read(elf, ".text", 0x1680CAB, 15)
    require(panic[4:7] == b"\x48\x8d\x3d" and panic[11:13] == b"\x6a\x24"
            and read(elf, ".rodata", resolve(panic, 7, 0x1680CAB), 36)
            == b"panic in a destructor during cleanup", "cleanup diagnostic")
    plt = read(elf, ".plt", RESUME, 6)
    require(plt[:2] == b"\xff\x25", "PLT jump")
    dynsym = elf.get_section_by_name(".dynsym")
    require([(r["r_info_type"], dynsym.get_symbol(r["r_info_sym"]).name)
             for r in elf.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_offset"] == resolve(plt, 2, RESUME)] == [(7, "_Unwind_Resume")],
            "PLT binding")
    require(all(a in fdes for a in [NEXT, VAULTS, DEX]), "helper FDE")
    require(all(a in fdes for a in (CHILDREN, TABLE_TREE, TABLE_RING)), "collection helpers")
    # Verify the serialized enum names through their actual string descriptors.
    labels = []
    variant_tags = [(0x85, 0x6460F28, b"normal"), (0x4B, 0x6460F50, b"child"),
                    (0x10F, 0x6460F78, b"parent")]
    for off, desc, label in variant_tags:
        pc = 0x2ED8C30 + off
        lea = read(elf, ".text", pc, 7)
        require(lea[:3] == b"\x48\x8d\x0d" and resolve(lea, 3, pc) == desc, "descriptor")
        for slot, expected in ((desc, b"VaultRelationship"), (desc+16, label)):
            dest, = [a for p, r, a in struct.iter_unpack("<QQq", dyn) if p == slot and r == 8]
            n, = struct.unpack("<Q", read(elf, ".data.rel.ro", slot+8, 8))
            require(n == len(expected) and read(elf, ".rodata", dest, n) == expected, "enum label")
            labels.append(dict(slot=slot, literal=dest, value=expected.decode()))
    arms = helpers["dispatch"](elf, fdes)
    if report:
        coverage(arms)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for base, offset, target in EDGES:
        code = read(elf, ".text", base, fdes[base]["end"] - base)
        ins = {a: (op, arg) for a, _, op, arg in md.disasm_lite(code, base)}
        op, arg = ins[base+offset]
        require(op in ("call", "jmp") and arg == hex(target) and target in fdes, "response edge")
    records, bindings, bodies = [], {}, b""
    for name, (index, direct, start, _) in DROPS.items():
        arm = arms[index]
        wrappers = {39: 0x2EF5180, 23: 0x2EF89B0, 2: 0x2EF58E0, 3: 0x2EFDA40, 15: 0x2EF7330}
        require(arm["drop"] == direct and arm["wrapper"] == wrappers[index], "arm")
        obj = objects[name]
        raw = read(elf, ".text", start, fdes[start]["end"] - start)
        row = compare(name, obj, raw, bindings)
        row.update(source_offset=len(bodies), fde=fdes[start]["fde"], arm=arm)
        records.append(row)
        bodies += bytes.fromhex(obj["body"])
        for pos in [0] + [e["offset"] for e in obj["entries"]]:
            bad = bytearray(raw)
            bad[pos] ^= 1
            try:
                compare(name, obj, bad, {})
            except ValueError as exc:
                require(str(exc) == ("redirected call" if pos else "instruction change"),
                        "unexpected rejection")
            else:
                raise ValueError("missed corruption")
        print(name, hex(start), len(raw), "bytes,", len(row["raw_diff_offsets"]),
              "raw differences,", len(row["relocations"]), "relocations, 0 other differences",
              "instruction and all operand corruptions rejected")
    require(bindings[objects["Dex"]["symbol"]] == DEX, "row definition")
    require(bindings[objects["Summary"]["symbol"]] == SUMMARY, "summary definition")
    return dict(relationship_labels=labels, work_item=HERE.name, component="info-api", target=NODE, sha256=SHA,
                build=BUILD, objects=objects, bindings=bindings, edges=list(map(list, EDGES)),
                cleanup=nested_cleanup(elf, fdes), records=records), bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--coverage", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    print(HERE.name, NODE, SHA)
    if args.rebuild:
        print(" ".join(BUILD))
        require(build() == saved["objects"] == build(), "object drift")
        variant = build(control=True)
        for name in DROPS:
            a = bytes.fromhex(saved["objects"][name]["body"])
            b = bytes.fromhex(variant[name]["body"])
            diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            if name in ("PerpMeta", "Summaries", "Summary"):
                size, first = {"PerpMeta": (219, 28), "Summaries": (222, 29), "Summary": (45, 27)}[name]
                require(len(b) == size and diffs[0] == first, "layout or variant control")
                print(name, "two builds agree, variant length", size, "first change", first)
                continue
            if name == "Dex":
                require(len(b) == 341 and diffs[0] == 243, "vault stride control")
                print(name, "two builds agree, wider address changes extent to", len(b))
                continue
            expected = {"Health": [30], "DeployState": [147], "Web": [17, 21, 58, 138]}
            require(len(a) == len(b) and diffs == expected[name], "variant drift")
            print(name, "two builds agree, changed layout rejected at offsets", diffs)
    records, bodies = verify(saved["objects"], args.coverage)
    require(saved == records and bodies == (HERE / "bodies.bin").read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
