"""RE-006 #3915. Rebuild book event cleanup and its two jump tables."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-i3915-book-release-"
spec = spec_from_file_location("flush", HERE.parent / "RE-010-i3919-exchange-flush-records/census.py")
flush = module_from_spec(spec)
spec.loader.exec_module(flush)
event, c, check = flush.event, flush.c, flush.require
from byte_progress import load_registry

SHORT = 0x5945FF0
TAKE, WIDE, NICHE = 0x5B65890, 0x5B65C60, 0x5B20E00
SLICE = {TAKE: 0x5B10200, WIDE: 0x5B12AF0}
PERP, SPOT = 0x5947550, 0x5948DB0
DATA, EVENT, CLEAR = 0x59545C0, 0x5955290, 0x593D760
NODE, CHILD, CURSOR, TREE = 0x5953470, 0x5B1E430, 0x51DCF80, 0x5242F10
TABLE = {TAKE: 0x93E240, WIDE: 0x93E25C, SHORT: 0x93716C, PERP: 0x937188, SPOT: 0x9371A8}
ENTRY = {TAKE: 0x5B118C0, WIDE: 0x5B13310, SHORT: 0x5B118C0, PERP: 0x5B118C0, SPOT: 0x5B13310}
FREE = flush.FREE
SLOTS = {0x64DF4A0: 0x635DE30, 0x64DF4C0: 0x1680CAB,
         0x64EFA28: 0x5CAD7B0, 0x64DF830: 0x1680C10}
LABELS = {TAKE: "Consume 696-byte book journal record by value",
          WIDE: "Consume 712-byte book journal record by value",
          SLICE[TAKE]: "Book journal partial slice, 288-byte sides",
          SLICE[WIDE]: "Book journal partial slice, 296-byte sides",
          SHORT: "Seven-slot book event drop, 632-byte vector element",
          PERP: "Perp book event drop, 632-byte vector element",
          SPOT: "Spot book event drop, 648-byte vector element",
          DATA: "Nested book event payload and optional rows",
          EVENT: "Nested book event strings and two trees",
          CLEAR: "Clear spot book events, retain capacity"}


def build(path, probe):
    result = {}

    def collect(elf, table, sym, sec):
        key = next((x for x in ("Record", "Entry", "Data", "Node", "Event")
                    if "drop_in_place$LT$exch.." + x + "$GT$" in sym.name), None)
        if sym.name in ("clear", "consume"):
            key = sym.name
        if "exch..Part$u5d$" in sym.name:
            key = "slice"
        if "exch..Owned$LT$T" in sym.name:
            key = "owned"
        if "10dying_next17" in sym.name and sec.data_size == 938:
            key = "cursor"
        if "BTreeMap" in sym.name and sec.data_size == 730:
            key = "tree"
        if not key:
            return
        if key in ("Node", "Entry") and sym["st_info"]["bind"] == "STB_LOCAL":
            key += "_local"
        check(key not in result and sym["st_value"] == 0 and sym["st_size"] == sec.data_size, key)

        def links(name):
            out = []
            for r in elf.get_section_by_name(".rela" + name).iter_relocations():
                ref = table.get_symbol(r["r_info_sym"])
                if not ref.name:
                    check(ref["st_info"]["type"] == "STT_SECTION" and not ref["st_value"], "section")
                label = ref.name or elf.get_section(ref["st_shndx"]).name
                out.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
            return out

        body = (sym.name, sec.data(), links(sec.name))
        if key in ("cursor", "tree"):
            result[key] = body
            return
        refs = {name: off for off, kind, add, name in links(".eh_frame") if kind == 2 and add == 0}
        at = refs[sec.name] - 8
        eh = elf.get_section_by_name(".eh_frame").data()
        n, delta, _, width, aug = struct.unpack_from("<IIIIB", eh, at)
        pos = at + 4 - delta
        cie = eh[pos:pos+4+struct.unpack_from("<I", eh, pos)[0]]
        check(width == len(body[1]) and aug in (0, 4), "FDE coverage")
        lsda = b""
        if aug:
            name = ".gcc_except_table." + sym.name
            slot = "DW.ref.rust_eh_personality"
            check(refs[name] == at+17 and refs.get(slot, refs.get(".data."+slot)) == pos+19, "PC32")
            check(links(".data."+slot) == [(0, 1, 0, "rust_eh_personality")], "personality")
            lsda = elf.get_section_by_name(name).data()
        jumps = []
        if key in ("Record", "consume"):
            ro = ".rodata." + sym.name
            check(elf.get_section_by_name(ro).data() == bytes(4 * len(links(ro))), "unplaced table")
            jumps = links(ro)
        result[key] = body, (cie, eh[at:at+4+n], lsda), jumps

    event.build(path, probe, {}, collect)
    return result


def read(im, a, n):
    p = im.offset(a)
    return im.blob[p:p+n]


def frame(im, row, parts):
    cie, fde, lsda = parts
    addr = row["start"]
    c.START = addr
    if addr in SLICE.values():
        check(row["lsda"] is None and not lsda and len(cie) == 24 and fde[8:12] == bytes(4), "slice CIE")
        placed = bytearray(fde)
        struct.pack_into("<Ii", placed, 4, row["fde"]+4-row["cie"], addr-row["fde"]-8)
        n, = struct.unpack("<I", read(im, row["fde"], 4))
        target = read(im, row["fde"], n+4)
        check(cie == read(im, row["cie"], len(cie)) and len(placed)-len(target) in (0, 4)
              and placed[4:] == target[4:] + bytes(len(placed)-len(target)), "slice unwind")
        print(hex(addr), "CIE", len(cie), "FDE", len(placed), "vs", len(target), "no LSDA")
        return dict(row=row, cie=cie.hex(), fde=fde.hex(), placed_fde=placed.hex(), target_fde=target.hex())
    check(row["lsda"] is not None and lsda and len(cie) == 32, "EH")
    a, b = c.place_unwind(cie, fde, row, 0x64EFA28)
    t = c.frame(im.blob, im.offset(row["fde"]), row["end"]-addr)
    check(a == read(im, row["cie"], len(a)), "CIE")
    check(len(b)-len(t) in (0, 4) and b[4:] == t[4:] + bytes(len(b)-len(t)), "CFI")
    check(read(im, row["lsda"], len(lsda)) == lsda, "LSDA bytes")
    check(lsda[:3] == b"\xff\xff\x01" or lsda[:2] == b"\xff\x9b", "LSDA type")
    _, calls = c.decode(lsda if lsda[1] == 255 else b"\xff\xff\x01" + lsda[4:])
    for k in ("cie", "fde", "lsda"):
        wrong = dict(row, **{k: row[k]+4})
        check(c.place_unwind(cie, fde, wrong, 0x64EFA28)[1][4:len(t)] != t[4:], "frame shift")
    print(hex(addr), "CIE", len(a), "FDE", len(b), "vs", len(t), "LSDA", len(lsda), calls)
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), sites=calls,
                placed_cie=a.hex(), placed_fde=b.hex(), target_fde=t.hex())


def fields(addr):
    if addr in SLICE.values():
        return [(43, *FREE)]
    if addr in SLICE:
        item = (4, "exch..Owned$LT$T", ENTRY[addr])
        free = [102, 382, 403, 424, 548, 631, 652, 673, 769, 930]
        other = [(46, 2, ".rodata.", TABLE[addr]), (81, 4, "exch..Data$GT$", NICHE),
                 (164, *item), (315, *item), (955, *event.RESUME), (961, *event.PANIC)]
        other += [(o, 4, "BTreeMap", TREE) for o in (682, 708, 947)]
        other += [(o, 4, "10dying_next17", CURSOR) for o in (742, 791)]
    elif addr == NICHE:
        free = [127, 188]
        other = [(o, 4, "exch..Node$GT$", CHILD) for o in (53, 81)] + [(196, *event.RESUME)]
    elif addr == SHORT:
        item = (4, "exch..Entry$GT$", ENTRY[addr])
        cursor = (4, "10dying_next17", CURSOR)
        free = [112, 143, 174, 236, 456, 487, 518, 693, 775, 836, 994, 1057]
        other = [(46, 2, ".rodata.", TABLE[addr]), (81, 4, "exch..Data$GT$", DATA),
                 (309, *item), (425, 4, "exch..Event$GT$", EVENT), (809, *cursor),
                 (855, *cursor), (1025, *item), (1065, *event.RESUME), (1071, *event.PANIC)]
    elif addr in TABLE:
        item = (4, "exch..Entry$GT$", ENTRY[addr])
        cursor = (4, "10dying_next17", CURSOR)
        free = [86, 117, 148, 210, 269, 300, 331, 690, 779, 840, 956, 1073]
        other = [(46, 2, ".rodata.", TABLE[addr]), (421, *item), (452, 4, "exch..Data$GT$", DATA),
                 (478, 4, "exch..Event$GT$", EVENT), (813, *cursor), (855, *cursor), (1040, *item),
                 (1081, *event.RESUME), (1087, *event.PANIC)]
    elif addr == DATA:
        free = [90, 177]
        other = [(o, 4, "exch..Node$GT$", NODE) for o in (50, 99)] + [(185, *event.RESUME)]
    elif addr == EVENT:
        free = [62, 83, 128, 149, 170, 198]
        other = [(o, 4, "BTreeMap", TREE) for o in (92, 111, 221)]
        other += [(229, *event.RESUME), (235, *event.PANIC)]
    elif addr == CLEAR:
        free = []
        other = [(o, 4, "exch..Record$GT$", SPOT) for o in (49, 96)]
        other += [(109, *event.RESUME), (115, *event.PANIC)]
    elif addr in ENTRY.values():
        free, other = [39, 85, 121, 173], []
    else:
        check(addr in (NODE, CHILD), "node")
        free = [30, 51, 129, 164, 258, 279]
        other = [(o, 4, "exch..Node$GT$", CHILD) for o in (97, 209)]
        other += [(240, *event.RESUME), (287, *event.RESUME), (293, *event.PANIC)]
    return sorted(other + [(o, *FREE) for o in free])


def compare(im, rows, addr, obj):
    func, unwind, jumps = obj
    row = rows[addr]
    rec = event.check(im, addr, {addr: func}, [row], {addr: fields(addr)})
    if addr in LABELS:
        rec["unwind"] = frame(im, row, unwind)
        matches = {}
        raw, ops = func[1:]
        outside = [i for i in range(len(raw)) if not any(o <= i < o+4 for o, *_ in ops)]
        for base, other in rows.items():
            if other["end"] - base != len(raw):
                continue
            data = read(im, base, len(raw))
            if all(data[i] == raw[i] for i in outside):
                matches[base] = [base+o+4+struct.unpack_from("<i", data, o)[0] for o, *_ in ops]
        others = {EVENT: {0x230E2D0, 0x4E517C0}, CLEAR: {0x241B0A0}}.get(addr, set())
        check(matches.keys() == {addr} | others, "same-size FDE search")
        for peer in others:
            substitution = {0x230E2D0: {TREE: 0x24722C0}, 0x4E517C0: {},
                            0x241B0A0: {SPOT: 0x242B530}}[peer]
            check(matches[peer] == [substitution.get(t, t) for t in matches[addr]], "peer bindings")
        rec["all_shape_matches"] = matches
        print(hex(addr), "all matching shapes", [hex(a) for a in sorted(matches)])
    if addr in TABLE:
        check(func[2][0][-1] == ".rodata." + func[0], "own table")
        flush.CASES[addr] = (TABLE[addr], 0, "" if addr in (SHORT, TAKE, WIDE) else "extra_case", None, None)
        rec["table"] = flush.jump_table(im, addr, func[0], jumps)
    return rec


def direct(im):
    base, text = im.text_bytes()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = {a: [] for a in LABELS}
    for op in (b"\xe8", b"\xe9"):
        i = text.find(op)
        while 0 <= i <= len(text)-5:
            dest = base+i+5+struct.unpack_from("<i", text, i+1)[0]
            if dest in edges:
                addr = base+i
                start, end = im.fde(addr)
                decoded = {p: (n, name, args) for p, n, name, args in
                           md.disasm_lite(read(im, start, end-start), start)}
                check(decoded.get(addr) == (5, "call" if op == b"\xe8" else "jmp", hex(dest)), "xref")
                edges[dest].append([start, end, addr, read(im, addr-8, 13).hex()])
            i = text.find(op, i+1)
    for addr, count in [(TAKE, 1), (WIDE, 2), (SLICE[TAKE], 4), (SLICE[WIDE], 7),
                        (SHORT, 2), (PERP, 34), (SPOT, 26), (DATA, 7), (EVENT, 7), (CLEAR, 2)]:
        print(hex(addr), "direct sites", len(edges[addr]))
        check(len(edges[addr]) == count, "reference count")
    for start, dest, stride in [(0x594C310, PERP, 696), (0x594D4D0, SPOT, 712)]:
        check([a-start for s, _, a, _ in edges[dest] if s == start] == [64, 143], "iterator")
        check(all(read(im, start+o, 4) == struct.pack("<I", stride) for o in (57, 89, 136, 168)), "stride")
    return edges


def helper_gaps(im, result, known):
    gaps = {}
    for addr, key in [(NODE, "Node_local"), (TREE, "tree"), (CURSOR, "cursor")]:
        name, body, ops = result[key][0] if addr == NODE else result[key]
        _, end = im.exact_fde(addr)
        target = read(im, addr, end-addr)
        delta = None if len(target) != len(body) else [
            i for i, (x, y) in enumerate(zip(body, target, strict=True))
            if x != y and not any(o <= i < o+4 for o, *_ in ops)]
        print(hex(addr), "primary", len(body), "vs", len(target),
              "outside-field differences", None if delta is None else len(delta))
        check((len(body), None if delta is None else len(delta)) ==
              {NODE: (196, None), TREE: (730, 14), CURSOR: (938, 770)}[addr], key)
        gaps[addr] = dict(symbol=name, body=body.hex(), operands=ops, differences=delta,
                          target=target.hex(), existing=known[addr]["id"])
        if addr != NODE:
            s = known[addr]["source"]
            with (ROOT / s["path"]).open("rb") as f:
                f.seek(s["offset"])
                linked = f.read(s["length"])
            check(linked == target and c.digest(linked) == s["body_sha256"], "registered helper")
    return gaps


def compare_pair(im, rows, known):
    builds = {}
    for addr, delta in ((PERP, 8), (SPOT, 0), (SHORT, 8)):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            probe = flush.prepare(d, delta)
            src = probe/"exch/src/lib.rs"
            src.write_text((HERE/"record.rs").read_text().replace("DELTA: usize = 8", f"DELTA: usize = {delta}"))
            if addr == SHORT:
                src.write_text(src.read_text().replace("    Another(Inline),", "")
                               .replace("std::marker::PhantomPinned, ", ""))
            obj = build(d/"a", probe)
            check(obj == build(d/"b", probe), "two builds")
        print(hex(addr), "DELTA", delta, "two builds agree")
        builds[addr] = obj
        for role, refs in {
            "Record": ({81: "Data", 309: "Entry", 425: "Event", 809: "cursor",
                        855: "cursor", 1025: "Entry"} if addr == SHORT else
                       {421: "Entry", 452: "Data", 478: "Event", 813: "cursor", 855: "cursor", 1040: "Entry"}),
            "clear": {49: "Record", 96: "Record"},
            "Data": {50: "Node_local", 99: "Node_local"},
            "Event": {92: "tree", 111: "tree", 221: "tree"},
            "Node": {97: "Node", 209: "Node"},
        }.items():
            operands = {o: name.removeprefix(".text.") for o, _, _, name in obj[role][0][2]}
            for off, key in refs.items():
                other = obj[key] if key in ("cursor", "tree") else obj[key][0]
                check(operands[off] == other[0], "symbol " + key)
    perp, spot = builds[PERP], builds[SPOT]
    for role in ("Data", "Event", "tree", "cursor", "Node", "Node_local"):
        def code(a):
            variant = builds[a][role]
            return variant[1] if role in ("tree", "cursor") else variant[0][1]
        check(code(PERP) == code(SHORT) == code(SPOT), "shared " + role)
    check(builds[SHORT]["Entry"][0][1] == perp["Entry"][0][1], "short entry")
    controls = {}
    for role in ("Record", "clear", "Entry", "Data", "Event"):
        left, right = (x[role][0][1] for x in (perp, spot))
        changes = [i for i, (a,b) in enumerate(zip(left, right, strict=True)) if a != b]
        print("swap", role, changes)
        controls[role] = changes
    check(controls["clear"] == [41, 88] and not controls["Data"] and not controls["Event"], "width")
    check(len(controls["Entry"]) == 10 and len(controls["Record"]) == 24, "layout")
    for addr, role in [(PERP, "Record"), (SPOT, "Record"), (CLEAR, "clear"),
                       (ENTRY[PERP], "Entry"), (ENTRY[SPOT], "Entry")]:
        wrong = (spot if addr in (PERP, ENTRY[PERP]) else perp)[role][0][1]
        check(all(read(im, addr+i, 1)[0] != wrong[i] and
                  not any(o <= i < o+4 for o, *_ in fields(addr)) for i in controls[role]), "swapped")
    helpers = {}
    for addr, obj in [(ENTRY[PERP], perp["Entry"]), (ENTRY[SPOT], spot["Entry"]),
                      (NODE, spot["Node"]), (CHILD, spot["Node"])]:
        helpers[addr] = dict(record=compare(im, rows, addr, obj), source=obj[0][1].hex(),
                             existing=known[addr]["id"])
    gaps = helper_gaps(im, spot, known)
    for addr, delta in ((TAKE, 8), (WIDE, 0)):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            probe = flush.prepare(d, delta)
            src = probe/"exch/src/lib.rs"
            src.write_text((HERE/"consumer.rs").read_text().replace("DELTA: usize = 8", f"DELTA: usize = {delta}"))
            obj = build(d/"a", probe)
            check(obj == build(d/"b", probe), "consumer repeat")
        print(hex(addr), "DELTA", delta, "two builds agree")
        builds[addr] = builds[SLICE[addr]] = obj
        ops = {o: sym.removeprefix(".text.") for o, _, _, sym in obj["consume"][0][2]}
        check(ops[81] == obj["Data"][0][0] and ops[164] == ops[315] == obj["owned"][0][0], "consume")
        check(obj["owned"][0][1] == (spot if addr == WIDE else perp)["Entry"][0][1], "outlined element")
        for key, offsets in (("tree", (682, 708, 947)), ("cursor", (742, 791))):
            check(all(ops[o] == obj[key][0] for o in offsets) and obj[key][1] == spot[key][1], "consume " + key)
        check(obj["Node_local"][0][1] == spot["Node_local"][0][1], "local node gap")
        check(all(sym == ".text." + obj["Node_local"][0][0] for o, _, _, sym in obj["Data"][0][2]
                  if o in (53, 81)), "node binding")
    check(builds[TAKE]["Data"][0][1] == builds[WIDE]["Data"][0][1], "nested payload")
    nested = builds[TAKE]["Data"]
    helpers[NICHE] = dict(record=compare(im, rows, NICHE, nested), source=nested[0][1].hex(),
                          unwind=frame(im, rows[NICHE], nested[1]))
    for role in ("consume", "slice"):
        left, right = (builds[a][role][0][1] for a in (TAKE, WIDE))
        diff = [i for i, (x, y) in enumerate(zip(left, right, strict=True)) if x != y]
        print("swap", role, diff)
        check(len(diff) == 2, "consumer width")
        controls[role] = diff
    controls["wrong_clear"] = perp["clear"][0][1].hex()
    windows, records, bodies = [], [], bytearray()
    for addr, role in [(SHORT, "Record"), (PERP, "Record"), (SPOT, "Record"),
                       (DATA, "Data"), (EVENT, "Event"), (CLEAR, "clear"),
                       (TAKE, "consume"), (WIDE, "consume"),
                       (SLICE[TAKE], "slice"), (SLICE[WIDE], "slice")]:
        obj = builds.get(addr, spot)[role]
        rec = compare(im, rows, addr, obj)
        body = obj[0][1]
        rec["source_offset"] = len(bodies)
        evidence = PACKET + "/windows.json"
        windows.append(dict(
            id=PREFIX+format(addr, "x"), target="node115", component="orderbook",
            dependency="rust-alloc" if addr == CLEAR else "rust-core",
            start=addr, end=rec["end"], label=LABELS[addr],
            boundary_basis="Complete node #115 FDE, direct references and matching STT_FUNC",
            source_kind="Rust 1.95.0 Vec::clear and drop glue, two clean ThinLTO builds",
            source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=len(bodies),
                        length=len(body), body_sha256=rec["source_body_sha256"]),
            evidence=evidence, target_body_sha256=rec["target_body_sha256"],
            relocations=dict(path=evidence, pointer=["records", len(records), "relocations"])))
        records.append(rec)
        bodies.extend(body)
    return dict(windows=windows, records=records, controls=controls, helpers=helpers, gaps=gaps), bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    relative = im.relative()
    check(all(relative[a] == dest for a, dest in SLOTS.items()), "runtime slots")
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    known = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
    edges = direct(im)
    doc, bodies = compare_pair(im, rows, known)
    doc.update(target=dict(sha256=c.TARGET), slots=SLOTS, edges=edges)
    files = {"windows.json": (json.dumps(doc, indent=2)+"\n").encode(), "bodies.bin": bodies}
    for name, data in files.items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        sys.path.insert(0, str(HERE.parent / "RE-006-node115-orderbook-fde-rebuild"))
        import register
        register.PACKET, register.PREFIX = PACKET, PREFIX
        register.PINNED = (*files, "README.md", "record.rs", "consumer.rs", "release.py")
        register.main()
    elif not args.write:
        check(all(known[w["start"]] == w for w in doc["windows"]), "registry")


if __name__ == "__main__":
    main()
