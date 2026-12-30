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
RELEASE, SPOT, TWAPS = 0x2F03390, 0x2F03F70, 0x2F03D80
OPTIONAL, TREE, CAPPED = 0x2F02700, 0x2F0D7C0, 0x2F0D2A0
TWAP_NEXT, CAP_NEXT = 0x2F08EA0, 0x2F0AC40
ORDER, ORDERS, CONTEXTS = 0x2EE7A10, 0x2EEA880, 0x2F03C20
META, TABLE_TREE, TABLE_RING = 0x2F02B70, 0x2F0D370, 0x2EE1BB0
# Only the first three are new windows. Compare the callees in this same build.
FUNCTIONS = {
    "Release": (RELEASE, [FREE]*4 + [ORDERS, FREE, META, FREE, FREE, FREE,
                          TWAP_NEXT, FREE, TWAP_NEXT, SPOT, FREE, FREE, CAP_NEXT,
                          FREE, CAP_NEXT, FREE, FREE, FREE, META, FREE, TWAPS,
                          SPOT, CONTEXTS, CAPPED, PANIC, FREE, RESUME]),
    "WebSpot": (SPOT, [FREE]*5 + [TREE, FREE, TREE, FREE, TREE, OPTIONAL, OPTIONAL, RESUME, PANIC]),
    "Twaps": (TWAPS, [FREE, FREE, TWAP_NEXT, FREE, TWAP_NEXT, FREE]),
    "Optional": (OPTIONAL, [FREE, TREE]),
    "PerpMeta": (META, [FREE, FREE, TABLE_TREE, TABLE_RING, FREE, FREE, RESUME]),
    "Contexts": (CONTEXTS, [FREE, FREE]),
    "Orders": (ORDERS, [ORDER, ORDER, RESUME, PANIC]),
    "OpenOrders": (0x2F02E20, [ORDERS, FREE, FREE, RESUME]),
    "Order": (ORDER, [FREE, FREE, ORDER, FREE, FREE, ORDER, RESUME, FREE, FREE, RESUME, PANIC]),
}
PADS = {
    0x2F02E20: [(7, 0x36, 0)],
    RELEASE: [(0xF9, 0x472, 0), (0x123, 0x46D, 0), (0x27E, 0x461, 0), (0x2C2, 0x4CC, 0),
              (0x2D5, 0x468, 0), (0x39F, 0x463, 0), (0x3EA, 0x4F8, 0),
              (0x49A, 0x4F2, 1), (0x4C5, 0x4F2, 1), (0x4D3, 0x4F2, 1),
              (0x4DF, 0x4F2, 1), (0x4EB, 0x4F2, 1)],
    SPOT: [(0xF0, 0x182, 0), (0x121, 0x17D, 0), (0x189, 0x1A2, 1), (0x195, 0x1A2, 1)],
    ORDER: [(0x60, 0xB7, 0), (0xD0, 0x123, 1)],
    ORDERS: [(0x30, 0x46, 0), (0x5F, 0x71, 1)],
}
EDGES = [
    (0x2EFE550, 0x51, 0x2F0EB30),
    (0x2EFC340, 0x51, 0x2EAD460), (0x2EAD460, 0x41, 0x2F15790),
    (0x2EAD460, 0x96, 0x2F15790),
    (0x2EFCE50, 0x51, 0x2F13180),
    (0x2F13180, 0xED, 0x2EBDC50), (0x2EBDC50, 0xDC, 0x2F15790),
    (0x2F13180, 0x15F, 0x2F15D80), (0x2F15D80, 0x14, 0x2EC0E70),
    (0x2EC0E70, 0xBA, 0x2F18910),
    (0x2F13180, 0x219, 0x2F15E00), (0x2F15E00, 0x14, 0x2EBE9D0),
    (0x2EBE9D0, 0x162, 0x2EB29B0), (0x2EB29B0, 0x598, 0x2ED8740),
    (0x2F13180, 0x23A, 0x2F16000), (0x2F16000, 0x14, 0x2EBD2C0),
    (0x2EBD2C0, 0xBA, 0x2F0EB30),
    (0x2F13180, 0x257, 0x2F16040), (0x2F16040, 0x14, 0x2EBB420),
    (0x2EBB420, 0xDC, 0x2ED7F30),
    (0x2F13180, 0x2A2, 0x2F15DC0), (0x2F15DC0, 0x14, 0x2EC6DF0),
]


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(control=None):
    src = (HERE / "src/main.rs").read_text()
    if control == "indirect":
        src = src.replace("pub fn release(_web: Box<Content>) {}", "pub struct Indirect(pub Box<Content>);")
        src = src.replace("release as fn(Box<Content>)",
                          "std::ptr::drop_in_place::<Indirect> as unsafe fn(*mut Indirect)")
    elif control == "wider":
        src = src.replace("agent: [u8; 21]", "agent: [u8; 29]")
        for n in (3, 10):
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
                if (sym.name.startswith("_ZN5probe7release17h") or
                        (control == "indirect" and "drop_in_place$LT$probe..Indirect$GT$" in sym.name)):
                    names.append("Release")
                if "drop_in_place$LT$core..option..Option$LT$probe..WebAmounts$GT$$GT$" in sym.name:
                    names.append("Optional")
                if "drop_in_place$LT$alloc..vec..Vec$LT$probe..SpotCtx$GT$$GT$" in sym.name:
                    names.append("Contexts")
                if "alloc..vec..Vec" in sym.name and "Drop$GT$4drop17h" in sym.name:
                    if any("probe..Order$GT$" in table.get_symbol(r["r_info_sym"]).name
                           for r in rela.iter_relocations()):
                        names.append("Orders")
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
            if target in (TWAP_NEXT, CAP_NEXT):
                require("btree3map25IntoIter" in symbol and "10dying_next17h" in symbol, "iterator")
            elif target == TABLE_RING:
                require("vec_deque..VecDeque" in symbol and "Drop$GT$4drop17h" in symbol, "deque")
            elif target in (TREE, TABLE_TREE, CAPPED):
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
    require(arms[1]["wrapper"] == 0x2EFCE50 and arms[1]["drop"] == RELEASE, "dispatch")
    require(arms[12]["wrapper"] == 0x2EFC340 and arms[12]["drop"] == 0x2F02E20, "order vector")
    require(arms[9]["wrapper"] == 0x2EFE550 and arms[9]["drop"] == SPOT
            and arms[3]["drop"] == META, "shared drops")
    require(all(v in fdes for v in (TWAP_NEXT, CAP_NEXT, TABLE_RING, TABLE_TREE, CAPPED)), "FDE")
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

    # The caller transfers the heap pointer itself. Passing its address changes three bytes.
    dispatcher = {a: (op, arg) for a, _, op, arg in md.disasm_lite(code(0x2F00C30), 0x2F00C30)}
    require(dispatcher[0x2F010DE] == ("mov", "r14, qword ptr [r14 + 8]")
            and dispatcher[0x2F010ED] == ("mov", "rdi, r14")
            and arms[1]["normal"] == 0x2F010F0, "box transfer")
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
    twin = code(0x2EE9C30)
    for off in (394, 406):
        require(resolve(twin, off, 0x2EE9C30) == 0x2EE7500, "twin edge")
    # Read each real operand at its own VA, without rebasing or patching the body.
    require([i for i, (x, y) in enumerate(zip(twin, code(SPOT), strict=True)) if x != y
             and not any(r["offset"] <= i < r["offset"]+4 for r in records[1]["relocations"])]
            == [], "twin instructions")
    reject("WebSpot", objects, twin, "redirected operand", va=0x2EE9C30)
    print("0x2ee9c30 rejected, both optional-map calls go to 0x2ee7500 instead of 0x2f02700")
    return dict(work_item=HERE.name, component="info-api", target=NODE, sha256=SHA,
                build=BUILD, objects=objects, bindings=bindings, edges=list(map(list, EDGES)),
                dispatch=[a for a in arms if "drop" in a], cleanup=tables, records=records), bodies


def reject(name, objects, raw, reason, **kwargs):
    try:
        compare(name, objects, raw, {}, **kwargs)
    except ValueError as exc:
        require(str(exc) == reason, "unexpected rejection")
    else:
        raise ValueError("missed corruption")


def coverage(arms):
    """Report the current mixed catalogue, preserving any comparison failures."""
    data = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
    direct = {a["drop"]: a["length"] for a in arms}
    require(len(direct) == 34 and sum(direct.values()) == 6973, "direct inventory")
    counts = {}
    seen = set()
    for window in data["windows"]:
        va = window["start"]
        if window["target"] != "node115" or va not in direct:
            continue
        require(window["end"] == va + direct[va] and va not in seen, "overlap or extent")
        seen.add(va)
        group = "dependency" if window.get("dependency") else window["component"]
        status = "raw" if window["raw_equal"] else "relocation" if window["relocation_qualified"] else "unmatched"
        count = counts.setdefault((group, status), [0, 0])
        count[0] += 1
        count[1] += direct[va]
        if status == "unmatched":
            print("Catalogue mismatch", hex(va), window["id"], window["non_relocation_difference_offsets"])
    for key, (count, size) in sorted(counts.items()):
        print(*key, count, "FDEs", size, "bytes")
    print("Unregistered direct pairs", [hex(va) for va in sorted(direct.keys() - seen)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--coverage", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    print(HERE.name, NODE, SHA)
    if args.rebuild:
        print(" ".join(BUILD))
        require(build() == saved["objects"] == build(), "object drift")
        indirect = build(control="indirect")["Release"]
        original = saved["objects"]["Release"]
        a, b = (bytes.fromhex(obj["body"]) for obj in (original, indirect))
        require([i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y] == [15, 16, 19],
                "indirect argument control")
        print("Indirect Box drop rejected at offsets 15, 16 and 19")
        variant = build(control="wider")
        for name, (size, first) in {"Release": (1334, 354), "WebSpot": (440, 24),
                                    "Twaps": (503, 37)}.items():
            a = bytes.fromhex(saved["objects"][name]["body"])
            b = bytes.fromhex(variant[name]["body"])
            require(len(b) == size and a[:first] == b[:first] and a[first] != b[first],
                    "layout control")
            print(name, "two builds agree, wider layout gives", size, "bytes, first change", first)
    records, bodies = verify(saved["objects"])
    if args.coverage:
        coverage(records["dispatch"])
    require(saved == records and bodies == (HERE / "bodies.bin").read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
