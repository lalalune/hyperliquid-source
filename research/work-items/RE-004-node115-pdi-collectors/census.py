"""RE-004 #3908. Bind each checked range to its actual compiled consumer."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
PACKETS = ROOT/"research/work-items"
DRIVER = PACKETS/"RE-004-node115-asset-price-triple/register.py"
WINDOW_PREFIX = "node115-re004-pdi-collectors-"
S = runpy.run_path(str(PACKETS/"RE-004-node115-spot-slot-collection/census.py"))
L = runpy.run_path(str(PACKETS/"RE-004-node115-spot-batch-linked/verify.py"))
V = runpy.run_path(str(PACKETS/"RE-007-node115-asset-decimals/verify.py"))
D, Q, Image, sha, check = (L[k] for k in ("D", "Q", "Image", "sha", "check"))
PDI, BOOK, MAP = 0x22b3160, 0x234b760, 0x236a120
VIEW, TRIPLE, SEARCH = 0x22e4810, 0x22e44c0, 0x24c7070
LABELS = {PDI: "Checked PDI range to asset IDs", BOOK: "PDI range to oracle and book prices",
          MAP: "PDI range to independent price triples"}
LOC, MUL, ADD = 0x64443f0, 0x64df870, 0x64df520
ERR, ALLOC, FREE, RESUME = 0x64df498, 0x64df480, 0x64df4a0, 0x63f0a50
SLOTS = {ERR: ("7raw_vec12handle_error", 0x141e264), ALLOC: ("_rjem_malloc", 0x6355830),
         FREE: ("_rjem_sdallocx", 0x635de30), MUL: ("panic_const_mul_overflow", 0x1681dc0),
         ADD: ("panic_const_add_overflow", 0x1681da0)}
TAIL = [LOC, MUL, LOC, ADD]
DEST = {PDI: [ERR, ALLOC, *TAIL, ERR, FREE, RESUME],
        BOOK: [ERR, ALLOC, ERR, VIEW, *TAIL, FREE, RESUME],
        MAP: [ERR, ALLOC, ERR, TRIPLE, *TAIL, FREE, RESUME],
        TRIPLE: [SEARCH]*3, SEARCH: []}
CALLS = {PDI: [0x2913ee4, 0x2be0874], BOOK: [0x2be70b6], MAP: [0x2c51483]}


def objects(directory):
    result = {}
    for path in sorted((directory/"release/deps").glob("asset_decimals-*.asset_decimals.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            name = sym.name
            sec = elf.get_section(sym["st_shndx"])
            if "9from_iter17h" in name:
                fields = list(D["relocations"](elf, sec))
                local = [f["symbol"] for f in fields if f["kind"] == 4 and f["symbol"] != "_Unwind_Resume"]
                if not local:
                    va = PDI
                else:
                    label, = local
                    va, = [v for v, pat in [(BOOK, "4View6prices"), (MAP, "5marks6prices")] if pat in label]
            elif "4View6prices17h" in name:
                va = VIEW
            elif "5marks6prices17h" in name:
                va = TRIPLE
            elif "16binary_search_by17h" in name:
                va = SEARCH
            else:
                continue
            if va == BOOK and va in result:
                old, _, prev = result[va]
                check(prev.data() == sec.data() and list(D["relocations"](old, prev)) == fields, "book copies")
                continue
            check(va not in result and sym["st_value"] == 0 and sym["st_size"] == len(sec.data()),
                  "ambiguous symbol or incomplete section " + name)
            result[va] = elf, name, sec
    check(set(result) == set(DEST) | {VIEW}, "specializations")
    return result


def view_fields(node, elf, sec):
    # The second SIMD constant has a nonzero symbol value within its pool.
    constants = V["CONTENTS"]["View::prices"]
    for r, row in zip(elf.get_section_by_name(".rela"+sec.name).iter_relocations(), V["FIRST"], strict=True):
        off = r["r_offset"]
        sym = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        pos = sym["st_value"]
        check(pos == (16 if off in (175, 687) else 0), "constant offset")
        if off in constants:
            data = elf.get_section(sym["st_shndx"]).data()
            n = constants[off]
            check(data[pos:pos+n] == node.read(row[-1], n, ".rodata"), "constant content")
        label = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=off, addend=r["r_addend"], kind=r["r_info_type"], width=4, symbol=label)


def bindings(va, fields, objs):
    if va == VIEW:
        # Prior table records effective RIP destinations, including addends
        # that refer to interior words of a constant.
        bases = []
        for f, (off, k, a, role, addr) in zip(fields, V["FIRST"], strict=True):
            check((f["offset"], f["kind"], f["addend"]) == (off, k, a) and
                  (role is None or role in f["symbol"]), "view reference")
            bases.append(addr-a-4)
        return bases
    for f, dest in zip(fields, DEST[va], strict=True):
        name = f["symbol"]
        if dest in SLOTS:
            check(f["kind"] == 9 and SLOTS[dest][0] in name, "GOT role")
        elif dest == LOC:
            check(f["kind"] == 2 and "anon." in name, "Location")
        else:
            expected = "_Unwind_Resume" if dest == RESUME else objs[dest][1]
            check(f["kind"] == 4 and name == expected, "direct call")
        check(f["addend"] == -4, "addend")
    return DEST[va]


def analyze(node, image, directory):
    model = Image(directory/"release/asset_decimals")
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    links = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = objects(directory)
    blob, records = bytearray(), []
    for va in (PDI, BOOK, MAP, VIEW, TRIPLE, SEARCH):
        elf, name, sec = objs[va]
        raw, target = sec.data(), node.code(va)
        addr = links[name]
        linked = model.code(addr)
        check(len(raw) == len(target) == len(linked), "extent " + hex(va))
        fields = (list(view_fields(node, elf, sec)) if va == VIEW else
                  list(D["relocations"](elf, sec)) if va != SEARCH else [])
        check(fields or elf.get_section_by_name(".rela"+sec.name) is None, "unexpected references")
        bases = bindings(va, fields, objs)
        placed = D["verify_section"](node, sec, va, ".text", fields, bases)
        operands = {i.address-va+off: i for i in node.instructions(va)
                    for off, width in [(i.imm_offset, i.imm_size), (i.disp_offset, i.disp_size)]
                    if width == 4 or (off == i.disp_offset and "rip" in i.op_str and off+4 == i.size)}
        edges = []
        for f, dest in zip(fields, bases, strict=True):
            off = f["offset"]
            ins = operands[off]
            check(ins.address+ins.size >= va+off+4, "operand position")
            if dest in objs:
                actual = addr+off+4+struct.unpack_from("<i", linked, off)[0]
                check(ins.mnemonic == "call" and Q["direct"](ins) == dest and
                      linked[off-1] == 0xe8 and actual == links[objs[dest][1]], "linked call")
                edges.append(list(map(hex, [ins.address, dest, addr+off-1, actual])))
        masks = [{k: v for k, v in f.items() if k != "symbol"} for f in fields]
        stats = Q["compare"](raw, target, masks)
        check(stats["relocation_qualified"], "unmasked difference")
        cfi, src = node.cfi(va), model.cfi(addr)
        check(cfi.rstrip(b"\0") == src.rstrip(b"\0"), "CFI " + hex(va))
        check(node.sites(va) == model.sites(addr), "LSDA " + hex(va))
        rec = dict(**node.frame(va), **stats, name=name, source_offset=len(blob),
                   source_body_sha256=sha(raw), target_body_sha256=sha(target),
                   placed_sha256=sha(placed), relocations=masks, symbols=[f["symbol"] for f in fields],
                   bases=list(map(hex, bases)), linked_address=hex(addr), edges=edges,
                   target_cfi=cfi.hex(), compiled_cfi=src.hex(), sites=node.sites(va))
        if va in LABELS:
            rec["callers"] = S["base"].callers(image, va, CALLS[va])
            rec["shape_matches"] = S["twins"](image, raw, masks)
            if va != PDI:
                wrong = bases.copy()
                wrong[3] = TRIPLE if va == BOOK else VIEW
                check(D["apply"](raw, va, fields, wrong) != target, "swapped price call")
        blob.extend(raw)
        records.append(rec)
    check(records[1]["source_body_sha256"] == records[2]["source_body_sha256"] and
          records[1]["linked_address"] != records[2]["linked_address"] and
          records[1]["name"] != records[2]["name"], "price specializations")
    return bytes(blob), records


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str((HERE/file).relative_to(ROOT)) for file in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records[:3]):
        va = r["start"]
        check(r["relocation_qualified"] and va in LABELS, "window")
        windows.append(dict(id=WINDOW_PREFIX+format(va, "x"), component="assets", target="node115",
                            label=LABELS[va], start=va, end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 and Rust FDEs with STT_FUNC, CFI and LSDA",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def main(out, generate):
    node = Image(Q["NODE"])
    image = S["base"].ref.x.load_image(expected=Q["SHA"])
    refs = L["dynamic"](node)
    for slot, (_, addr) in SLOTS.items():
        check(refs[slot] == (8, addr), "slot resolution")
    loc = L["location"](node, refs, LOC)
    check(loc == ["l1/src/asset/pdi.rs", 32, 14], "PDI location")
    blob, records = analyze(node, image, out/"a")
    check((blob, records) == analyze(node, image, out/"b"), "build drift")
    before = objects(out/"plain")
    plain = []
    for va in LABELS:
        elf, name, sec = before[va]
        raw = sec.data()
        target = node.code(va)
        fields = list(D["relocations"](elf, sec))
        check(len(raw) == (312 if va == PDI else 436), "control extent")
        if len(raw) == len(target):
            bases = bindings(va, fields, before)
            check(D["apply"](raw, va, fields, bases) != target, "plain variant matched")
        plain.append(dict(start=va, name=name, fields=fields, source_hex=raw.hex(),
                          source_sha256=sha(raw), length=len(raw), target_length=len(target),
                          equal_positions=sum(a == b for a, b in zip(raw, target))))
    doc = dict(before=plain, node_sha256=Q["SHA"], slots=SLOTS, location=loc, external=D["external_edges"](node),
               records=records)
    for file, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if generate:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, "stale "+file)
        print(file, sha(data))
    print("RE-004 #115", Q["SHA"], "two builds agree")
    for r in records:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw,",
              len(r["relocations"]), "placements, CFI/LSDA agree", r.get("shape_matches", "-"))
    for r in plain:
        print("without alignment", hex(r["start"]), r["length"], "vs", r["target_length"],
              "equal positions", r["equal_positions"])
    print("Swapped book and triple price calls rejected in both directions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
