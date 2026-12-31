"""Static #3921 Slice C comparison. No ELF linking or operand placement."""
import argparse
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
base = runpy.run_path(str(HERE.parent / "RE-012-i3921-info-api-settlement-drops-115/verify.py"))
NODE, SHA, BUILD = (base[k] for k in ("NODE", "SHA", "BUILD"))
require, read, resolve, sha = (base[k] for k in ("require", "read", "resolve", "sha"))
FREE, PANIC, RESUME = 0x64DF4A0, 0x64DF4C0, 0x63F0A50
TREE, OPTIONAL = 0x2F0D7C0, 0x2EE7500
BATCH, MULTI, DEX_TREE, RING, NEXT = 0x2F025A0, 0x2EE8360, 0x2F0E030, 0x2EE1800, 0x2F09600
REPLY, ROWS, SINGLE, SPOT = 0x2F02540, 0x2EEAA80, 0x2EE82B0, 0x2EE9C30
# Expected edges in object relocation order. Optional already has a foundation window.
FUNCTIONS = {
    "Reply": (REPLY, [ROWS, FREE, FREE, RESUME]),
    "Rows": (ROWS, [FREE, SPOT, SINGLE, RESUME, PANIC]),
    "Single": (SINGLE, [FREE, FREE, FREE, SPOT]),
    "Spot": (SPOT, [FREE]*5 + [TREE, FREE, TREE, FREE, TREE, OPTIONAL, OPTIONAL, RESUME, PANIC]),
    "Optional": (OPTIONAL, [FREE, TREE]),
    "Batch": (BATCH, [MULTI, FREE, MULTI, FREE, RESUME, PANIC]),
    "Multi": (MULTI, [FREE, DEX_TREE, RING, FREE, SPOT, FREE, SPOT, RESUME, PANIC]),
    "DexTree": (DEX_TREE, [NEXT, FREE, NEXT]),
    "Ring": (RING, [FREE, FREE]),
}
PADS = {
    BATCH: [(0x40, 0x7E, 0), (0x9F, 0xC8, 1)],
    MULTI: [(0x39, 0x9C, 0), (0x47, 0x78, 0), (0xA2, 0xAF, 1)],
    REPLY: [(0x13, 0x3B, 0)],
    ROWS: [(0x52, 0x116, 0), (0x12F, 0x141, 1)],
    SPOT: [(0xF0, 0x182, 0), (0x121, 0x17D, 0), (0x189, 0x1A2, 1), (0x195, 0x1A2, 1)],
}
# Serializer path, including tail transfers.
EDGES = [
    (0x2EFAC90, 0x220, 0x2EB17E0),
    (0x2EB17E0, 0x41, 0x2F13750), (0x2EB17E0, 0x96, 0x2F13750),
    (0x2F13750, 0xDE, 0x2EC1920), (0x2EC1920, 0x179, 0x2EAEFC0),
    (0x2EAEFC0, 0x436, 0x2F13FB0), (0x2F13750, 0xF0, 0x2F16000),
    (0x2F13750, 0x10E, 0x2F15EC0),
    (0x2EF6040, 0x220, 0x2EB4BB0),
    (0x2EB4BB0, 0x41, 0x2F135D0), (0x2EB4BB0, 0x96, 0x2F135D0),
    (0x2F135D0, 0xDE, 0x2EC96E0), (0x2EC96E0, 0xBA, 0x2F13FB0),
    (0x2F13FB0, 0xEC, 0x2F15E40), (0x2F15E40, 0x14, 0x2EC8AB0),
    (0x2EC8AB0, 0xDC, 0x2EE20A0), (0x2EE20A0, 0x74, 0x2EC9E60),
    (0x2EC9E60, 0xBA, 0x2F06B30),
    (0x2F135D0, 0xF0, 0x2F16000), (0x2F16000, 0x14, 0x2EBD2C0),
    (0x2EBD2C0, 0xBA, 0x2F0EB30), (0x2F0EB30, 0x98, 0x2EBE740),
    (0x2EBE740, 0xDC, 0x2F0E8C0), (0x2F0EB30, 0xD3, 0x2EC2310),
    (0x2EC2310, 0xDC, 0x2F0E770),
]


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(control=False):
    src = (HERE / "src/main.rs").read_text()
    if control:
        src = src.replace("abstraction: Option<u8>", "abstraction: Option<u64>")
        for n in (3, 11):
            src = src.replace(f"rest: [u64; {n}]", f"rest: [u64; {n+1}]")
    found = {}
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        (path / "src").mkdir()
        (path / "src/main.rs").write_text(src)
        subprocess.run(BUILD, cwd=path, check=True)
        for obj in (path / "objects").glob("*.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                section = elf.get_section(sym["st_shndx"])
                rela = elf.get_section_by_name(".rela" + section.name)
                if not rela:
                    continue
                names = [name for name in FUNCTIONS if f"drop_in_place$LT$probe..{name}$GT$" in sym.name]
                if "drop_in_place$LT$core..option..Option$LT$probe..Amounts$GT$$GT$" in sym.name:
                    names.append("Optional")
                if "alloc..vec..Vec" in sym.name and "Drop$GT$4drop17h" in sym.name:
                    if any("probe..Single$GT$" in table.get_symbol(r["r_info_sym"]).name
                           for r in rela.iter_relocations()):
                        names.append("Rows")
                if "Drop$GT$4drop17h" in sym.name:
                    if "vec_deque..VecDeque" in sym.name:
                        names.append("Ring")
                    if "btree..map..BTreeMap" in sym.name and any(
                            "dying_next" in table.get_symbol(r["r_info_sym"]).name
                            for r in rela.iter_relocations()):
                        names.append("DexTree")
                if not names:
                    continue
                name, = names
                require(name not in found and section.name == ".text." + sym.name
                        and not sym["st_value"] and sym["st_size"] == section.data_size
                        and rela["sh_info"] == sym["st_shndx"], "ambiguous or partial section")
                entries = []
                for r in rela.iter_relocations():
                    target = table.get_symbol(r["r_info_sym"])
                    symbol = target.name
                    if target["st_info"]["type"] == "STT_SECTION":
                        # Local function at offset zero. Bind to the exact defining section.
                        symbol = elf.get_section(target["st_shndx"]).name.removeprefix(".text.")
                        require(symbol == next(s.name for s in table.iter_symbols()
                                               if s["st_shndx"] == target["st_shndx"]
                                               and s["st_info"]["type"] == "STT_FUNC"), "local symbol")
                    entries.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                        addend=r["r_addend"], symbol=symbol))
                found[name] = dict(symbol=sym.name, body=section.data().hex(), entries=entries)
    require(found.keys() == FUNCTIONS.keys(), "missing function")
    return found


def compare(name, objects, raw, bindings, *, va=None):
    start, expected = FUNCTIONS[name]
    if va is not None:
        start = va
    obj = objects[name]
    body = bytes.fromhex(obj["body"])
    require(len(raw) == len(body), "extent")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(body, start))
    require(sum(i.size for i in instructions) == len(body), "decode")
    ends = {i.address + i.size - start: i for i in instructions}
    local = {va: objects[key]["symbol"] for key, (va, _) in FUNCTIONS.items()}
    mask, relocs = set(), []
    for row, target in zip(obj["entries"], expected, strict=True):
        off, symbol = row["offset"], row["symbol"]
        ins = ends[off+4]
        field = set(range(off, off+4))
        require(row["addend"] == -4 and row["width"] == 4 and body[off:off+4] == bytes(4)
                and not mask & field, "operand")
        mask.update(field)
        if target in (FREE, PANIC):
            require(row["kind"] == 9 and ins.disp_size == 4 and "[rip]" in ins.op_str
                    and ins.mnemonic in ("call", "jmp", "mov"), "GOT")
            require(symbol == "sdallocx" if target == FREE else symbol.endswith("16panic_in_cleanup"),
                    "GOT symbol")
        else:
            require(row["kind"] == 4 and ins.imm_size == 4 and ins.mnemonic in ("call", "jmp"),
                    "direct")
            if target == NEXT:
                require("btree3map25IntoIter" in symbol and "10dying_next17h" in symbol, "iterator")
            elif target == TREE:
                require("btree..map..BTreeMap" in symbol and "Drop$GT$4drop17h" in symbol, "tree")
            else:
                require(symbol == ("_Unwind_Resume" if target == RESUME else local[target]),
                        "callee definition")
        require(resolve(raw, off, start) == target, "redirected operand")
        require(bindings.setdefault(symbol, target) == target
                and len(set(bindings.values())) == len(bindings), "binding collision")
        relocs.append({k: row[k] for k in ("offset", "width", "kind", "addend")})
    diffs = [i for i, (a, b) in enumerate(zip(body, raw)) if a != b]
    require(set(diffs) <= mask, "instruction change")
    return dict(name=name, start=start, end=start+len(raw), target_sha256=sha(raw),
                source_body_sha256=sha(body), raw_diff_offsets=diffs, non_reloc_diffs=0,
                relocations=relocs)


def verify(objects):
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "artifact digest")
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f for f in base["eh_frame_records"](data)[1]}
    arms = base["dispatch"](elf, fdes)
    require(arms[19]["wrapper"] == 0x2EF6040 and arms[19]["drop"] == REPLY, "dispatch")
    require(arms[20]["wrapper"] == 0x2EFAC90 and arms[20]["drop"] == BATCH
            and NEXT in fdes, "per-DEX dispatch")
    dyn = elf.get_section_by_name(".rela.dyn").data()
    require([(p, r, a) for p, r, a in struct.iter_unpack("<QQq", dyn) if p in (FREE, PANIC)]
            == [(FREE, 8, 0x635DE30), (PANIC, 8, 0x1680CAB)] and TREE in fdes, "helper binding")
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
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    def code(va):
        return read(elf, ".text", va, fdes[va]["end"] - va)

    for va, off, dest in EDGES:
        ins = {a: (op, arg) for a, _, op, arg in md.disasm_lite(code(va), va)}
        op, arg = ins[va+off]
        require(op in ("call", "jmp") and arg == hex(dest) and dest in fdes, "response edge")
    section = elf.get_section_by_name(".gcc_except_table")
    tables = []
    for va, sites in PADS.items():
        address = fdes[va]["lsda"]
        desc = base["decode_lsda"](section.data(), address, section["sh_addr"])
        require(desc["header"]["lpstart_encoding"] == 255, "landing pad base")
        for off, pad, action in sites:
            row, = [r for r in desc["call_sites"]
                    if 0 <= off - r["start_offset"] <= r["byte_length"] - 5]
            require(int(row["landing_pad"], 16) == pad and row["action"] == action, "pad")
        tables.append(dict(start=va, lsda=address, calls=desc["call_sites"]))

    bindings, records, bodies = {}, [], b""
    for name, (start, _) in FUNCTIONS.items():
        raw = code(start)
        row = compare(name, objects, raw, bindings)
        row.update(source_offset=len(bodies), fde=fdes[start]["fde"])
        bodies += bytes.fromhex(objects[name]["body"])
        records.append(row)
        for pos in [0] + [e["offset"] for e in objects[name]["entries"]]:
            bad = bytearray(raw)
            bad[pos] ^= 1
            reject(name, objects, bad, "redirected operand" if pos else "instruction change")
        print(name, hex(start), len(raw), "bytes,", len(row["raw_diff_offsets"]),
              "raw differences,", len(row["relocations"]), "relocations, 0 other differences",
              "instruction and operand corruptions rejected")
    # Same instruction stream, different unwind helper. Reject even with a fresh binding map.
    twin = code(0x2F03F70)
    for off in (394, 406):
        require(resolve(twin, off, 0x2F03F70) == 0x2F02700, "twin edge")
    # Read each real operand at its own VA, without rebasing or patching the body.
    require([i for i, (x, y) in enumerate(zip(twin, code(SPOT), strict=True)) if x != y
             and not any(r["offset"] <= i < r["offset"]+4 for r in records[3]["relocations"])]
            == [], "twin instructions")
    reject("Spot", objects, twin, "redirected operand", va=0x2F03F70)
    print("0x2f03f70 excluded, both optional-map calls go to 0x2f02700 instead of 0x2ee7500")
    return dict(work_item=HERE.name, component="info-api", target=NODE, sha256=SHA,
                build=BUILD, objects=objects, bindings=bindings, edges=list(map(list, EDGES)),
                dispatch=arms[19:21], cleanup=tables, records=records), bodies


def reject(name, objects, raw, reason, **kwargs):
    try:
        compare(name, objects, raw, {}, **kwargs)
    except ValueError as exc:
        require(str(exc) == reason, "unexpected rejection")
    else:
        raise ValueError("missed corruption")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    print(HERE.name, NODE, SHA)
    if args.rebuild:
        print(" ".join(BUILD))
        require(build() == saved["objects"] == build(), "object drift")
        variant = build(control=True)
        for name, (size, first) in {"Reply": (94, 36), "Rows": (327, 35),
                                    "Single": (160, 83), "Spot": (440, 24),
                                    "Batch": (206, 57), "Multi": (175, 11),
                                    "Ring": (461, 9)}.items():
            a = bytes.fromhex(saved["objects"][name]["body"])
            b = bytes.fromhex(variant[name]["body"])
            require(len(b) == size and a[:first] == b[:first] and a[first] != b[first],
                    "layout control")
            print(name, "two builds agree, wider layout gives", size, "bytes, first change", first)
    records, bodies = verify(saved["objects"])
    require(saved == records and bodies == (HERE / "bodies.bin").read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
