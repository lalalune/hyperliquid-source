"""RE-010 #3919. Validator vote clone and nested outcome dispatch, static #115."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-i3919-validator-outcomes-"
VOTE, TEMPLATE, ARGS = 0x2337c00, 0x2331270, 0x233be70
LABELS = {VOTE: "ValidatorL1VoteAction clone with inlined outcome operation",
          TEMPLATE: "Template clone in validator vote", ARGS: "OutcomeArgs clone in validator vote"}
TABLE = 0x5ea7f8


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet+"/bodies.bin", packet+"/census.json"
    if [r["start"] for r in records] != list(LABELS):
        raise ValueError("only new clones")
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), label=f"{LABELS[a]} ({a:#x})",
                            component="action-wire", target="node115", start=a, end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=r["source_offset"],
                                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0 derived Clone, MIT vote probe",
                            boundary_basis="Full #115 FDE, vote switches and xrefs, STT_FUNC and placed unwind",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


def read_build(d):
    p, = (d/"nested").glob("probe.probe.*-cgu.2.rcgu.o")
    functions, jumps, helpers = {}, [], {}
    with p.open("rb") as f:
        elf = c.ELFFile(f)
        tab = elf.get_section_by_name(".symtab")
        for sym in tab.iter_symbols():
            n, length = sym.name, sym["st_size"]
            if sym["st_info"]["type"] != "STT_FUNC" or not length:
                continue
            if "5clone17" not in n:
                continue
            if "action..ValidatorL1VoteAction$" in n:
                a = VOTE
                require(elf.get_section_by_name(".rodata."+n).data() == bytes(80), "two tables")
                for r in elf.get_section_by_name(".rela.rodata."+n).iter_relocations():
                    s = tab.get_symbol(r["r_info_sym"])
                    require((r["r_offset"], r["r_info_type"], s["st_shndx"], s["st_value"]) ==
                            (4*len(jumps), 2, sym["st_shndx"], 0), "switch field")
                    jumps.append(r["r_addend"])
            elif "action..Template$u20" in n:
                a = TEMPLATE
            elif "action..OutcomeArgs$" in n:
                a = ARGS
            elif "action..Rows$" in n:
                a, = [v for v in (m.NAMES, m.TEMPLATES, m.INSTANCES) if m.EXTENTS[v] == length]
            else:
                continue
            require(a not in functions, "duplicate")
            functions[a] = c.read_symbol(elf, tab, sym)
    require(len(functions) == 6 and len(jumps) == 20, "vote clone family")
    loc, = {name for fn in functions.values() for _, k, _, name in fn[2] if k == 2 and "anon." in name}
    locations = []
    refs = {name for fn in functions.values() for _, k, _, name in fn[2] if k == 4}
    refs -= {fn[0] for fn in functions.values()}
    refs.discard("_Unwind_Resume")
    for obj in sorted((d/"nested").glob("probe.*rcgu.o")):
        with obj.open("rb") as f:
            elf = c.ELFFile(f)
            if not elf.get_section_by_name(".symtab"):
                continue
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym.name == loc and sym["st_size"] == 24:
                    locations.append(m.location(obj, sym["st_shndx"]))
                if sym.name in refs and sym["st_size"]:
                    require(sym.name not in helpers, "unique definition")
                    helpers[sym.name] = c.read_symbol(elf, elf.get_section_by_name(".symtab"), sym)
    location, = locations
    require(set(helpers) == refs, "missing helper")
    return functions, jumps, location, helpers


def compare_vote(im, row, fn, jumps):
    name, body, ops, cie, fde, lsda = fn
    target = m.raw(im, VOTE, row["end"]-VOTE)
    require(len(body) == len(target) == 2902 and len(ops) == 61, "vote extent")
    refs = []
    for off, k, addend, symbol in ops:
        if off in (60, 375):
            refs.append((off, 2, -4 if off == 60 else 24, ".rodata."+name, TABLE))
        elif "String" in symbol and k == 9:
            refs.append((off, 9, -4, "String", 0x64df710))
        elif off in m.DIRECT[VOTE]:
            refs.append((off, 4, -4, *m.DIRECT[VOTE][off]))
        else:
            ref, = [r for r in [c.COPY, c.FREE, c.ALLOC, c.ERROR, c.RESUME,
                                (9, "panic_in_cleanup", 0x64df4c0)] if r[1] in symbol]
            refs.append((off, ref[0], -4, ref[1], ref[2]))

    def valid(blob, fields):
        placed = bytearray(body)
        for (off, k, addend, symbol), (o, kind, expected, role, dest) in zip(fields, refs, strict=True):
            if (off, k, addend) != (o, kind, expected) or role not in symbol or body[o:o+4] != bytes(4):
                return False
            struct.pack_into("<i", placed, o, dest+addend-VOTE-o)
        return placed == blob

    require(valid(target, ops), "placement")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "corruption")
    for i, (off, k, addend, symbol) in enumerate(ops):
        for bad in [(off, k, addend, "wrong"), (off, k, addend+1, symbol)]:
            require(not valid(target, ops[:i]+[bad]+ops[i+1:]), "field")
    require(not valid(target[:-1], ops) and not valid(target+b"x", ops), "extent")
    placed = struct.pack("<20i", *(VOTE+v-TABLE-4*i for i, v in enumerate(jumps)))
    require(m.raw(im, TABLE, 80) == placed, "both switches")
    destinations = [VOTE+v-4*(i if i < 7 else i-7) for i, v in enumerate(jumps)]
    require(destinations[5] == 0x2337d62 and destinations[1] == destinations[6] == 0x2337c49
            and all(VOTE <= v < row["end"] for v in destinations), "arms")
    masks = [dict(offset=o, width=4, kind=k, addend=d) for o, k, d, _ in ops]
    stats = c.compare(body, target, masks)
    frames = m.unwind(im, row, cie, fde, lsda)
    print(hex(VOTE), "raw", stats["raw_equal_bytes"], "outside", stats["equal_non_relocation_bytes"],
          "placed", len(body), "CIE FDE LSDA", len(cie), len(fde), len(lsda))
    print("switch destinations", [hex(a) for a in destinations])
    return dict(start=VOTE, end=row["end"], symbol=name, source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=stats,
                operands=ops, relocations=masks, fields=refs, frames=frames, switches=placed.hex(),
                addends=jumps, destinations=destinations,
                rejected=dict(bytes=len(body), extents=2, symbols=len(ops), addends=len(ops)))


def compare_helper(im, row, fn):
    a, length = row["start"], row["end"] - row["start"]
    name, body, ops, cie, fde, lsda = fn
    data = m.raw(im, a, length)
    rec = dict(row=row, symbol=name, body=body.hex(), target_sha256=c.digest(data),
               operands=ops, cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex())
    if len(body) != length:
        require(a == 0x24f3f90 and (len(body), length) == (924, 1353), "unexpected extent mismatch")
        rec["extent_mismatch"] = [len(body), length]
        return rec
    masks = [dict(offset=o, width=4, kind=k, addend=d) for o, k, d, _ in ops]
    masked = {i for o, *_ in ops for i in range(o, o+4)}
    diffs = [i for i, x in enumerate(body) if i not in masked and data[i] != x]
    rec["differences"] = diffs
    rec["targets"] = [a+o-b+struct.unpack_from("<i", data, o)[0] for o, _, b, _ in ops]
    if diffs:
        require(a == 0x233bca0 and diffs == [230, 231, 234, 235, 236, 239,
                                            240, 241, 244, 245, 246, 249], "other non-field mismatch")
        require(data[230:240] == body[240:250] and data[240:250] == body[230:240],
                "priced instance scalar and vector copy order")
        return rec
    rec["comparison"] = c.compare(body, data, masks)
    require(fde[8:12] == bytes(4) and struct.unpack_from("<I", fde, 12)[0] == length, "frame size")
    placed, common = bytearray(fde), bytearray(cie)
    struct.pack_into("<Ii", placed, 4, row["fde"]+4-row["cie"], a-row["fde"]-8)
    if lsda:
        require(lsda == m.raw(im, row["lsda"], len(lsda)), "LSDA")
        struct.pack_into("<i", placed, 17, row["lsda"]-row["fde"]-17)
        struct.pack_into("<i", common, 19, 0x64efa28-row["cie"]-19)
    else:
        require(row["lsda"] is None, "no LSDA")
    require(common == c.frame(im.blob, im.offset(row["cie"])), "CIE")
    actual = c.frame(im.blob, im.offset(row["fde"]))
    rec["placed_fde"] = placed.hex()
    rec["target_fde"] = actual.hex()
    rec["frame_equal"] = actual == placed
    print("helper", hex(a), length, "outside", length-len(masked),
          "FDE", len(placed), len(actual), placed == actual)
    return rec


def check(im, rows, functions, jumps, location, helpers):
    sizes = {fn[0]: len(fn[1]) for fn in [*functions.values(), *helpers.values()]}
    c.RELATIVE[0x64df710] = 0x141e750
    loc, name = location
    require(loc == m.raw(im, 0x64304c0, 24) and name == m.raw(im, 0x4449e9, 91), "location")
    m.DIRECT.update({
        VOTE: {401: ("OutcomeArgs", ARGS), 621: ("BTreeMap", 0x246cb30),
               812: ("PricedTemplateInstance", 0x233bca0), 1073: ("unchecked_iterator", 0x296d7c0),
               1106: ("unchecked_iterator", 0x296d7c0), 1338: ("BTreeMap", 0x246ccc0),
               1499: ("action..Template$", TEMPLATE), 1735: ("Rows", m.NAMES),
               2000: ("OutcomeArgs", ARGS), 2076: ("PricedTemplateInstance", 0x233bca0),
               2093: ("Rows", m.INSTANCES), 2209: ("action..Template$", TEMPLATE),
               2229: ("Rows", m.TEMPLATES), 2298: ("VecDeque", 0x24f3f90),
               **{o: ("NameAndDescription", 0x22fc710) for o in (2527, 2540, 2561, 2609, 2689)},
               2779: ("action..Template$", 0x230ff80), 2800: ("PricedTemplateInstance", 0x23117d0),
               2852: ("BTreeMap", 0x247a8f0)},
        TEMPLATE: {620: ("BTreeMap", 0x2461590), 644: ("VecDeque", 0x24ed650),
                   1055: ("NameAndDescription", 0x22fc710), 1065: ("UnvalidatedTemplateRole", 0x2310e30)},
        ARGS: {o: ("NameAndDescription", 0x22fc710) for o in (450, 471)},
    })
    records, controls, closure, bodies = [], [], [], bytearray()
    for a in [*LABELS, m.NAMES, m.TEMPLATES, m.INSTANCES]:
        fn = functions[a]
        if a == VOTE:
            record = compare_vote(im, rows[a], fn, jumps)
        else:
            c.FIELDS[a] = list(m.fields(a, fn[2]))
            record = c.check(im, rows, a, fn)
        by_offset = {o: sym for o, _, _, sym in fn[2]}
        for off, (_, dest) in m.DIRECT[a].items():
            sym = by_offset[off]
            if dest in functions:
                require(sym == functions[dest][0], "same object definition")
            closure.append(dict(caller=a, offset=off, callee=dest, symbol=sym,
                                compiled=sizes[sym], target=rows[dest]["end"]-dest))
        if a in LABELS:
            masked = {i for o, *_ in fn[2] for i in range(o, o+4)}
            copies = []
            for b, r in rows.items():
                if r["end"]-b != len(fn[1]):
                    continue
                p = im.offset(b)
                if all(i in masked or x == im.blob[p+i] for i, x in enumerate(fn[1])):
                    dests = [b+o+4+struct.unpack_from("<i", im.blob, p+o)[0] for o, *_ in fn[2]]
                    copies.append(dict(row=r, destinations=dests))
            record["copies"] = copies
            print("equal outside fields", [hex(r["row"]["start"]) for r in copies])
            record["source_offset"] = len(bodies)
            bodies.extend(fn[1])
            records.append(record)
        else:
            record["source_hex"] = fn[1].hex()
            controls.append(record)
    for edge in closure:
        print("call", hex(edge["caller"]), edge["offset"], hex(edge["callee"]), edge["compiled"], edge["target"])
    compared = {}
    for edge in closure:
        sym, dest = edge["symbol"], edge["callee"]
        if dest in functions:
            continue
        if dest not in compared:
            compared[dest] = compare_helper(im, rows[dest], helpers[sym])
        require(compared[dest]["symbol"] == sym, "same helper")
    calls = []
    base, text = im.text_bytes()
    for op in (b"\xe8", b"\xe9"):
        p = text.find(op)
        while 0 <= p < len(text)-4:
            if base+p+5+struct.unpack_from("<i", text, p+1)[0] == VOTE:
                parent, = [r for a, r in rows.items() if a <= base+p < r["end"]]
                calls.append(dict(site=base+p, parent=parent, opcode=op.hex(), context=text[p-16:p+16].hex()))
            p = text.find(op, p+1)
    require([(v["site"], v["opcode"]) for v in calls] == [(s, "e8") for s in
            (0x2348b0a, 0x2348ccd, 0x2360ee3, 0x2361213)], "direct callers")
    outer = rows[0x2beecd0]
    require(outer["end"] == 0x2bef496, "vote consumer extent")
    cells = 0x60a504
    arms = [cells+d for d in struct.unpack("<7i", m.raw(im, cells, 28))]
    require(arms[1] == arms[6] == 0x2bef10b and arms[5] == 0x2bef239 and
            all(outer["start"] <= a < outer["end"] for a in arms), "vote consumer switch")
    edges = []
    for site, dest in [(0x2bef004, 0x23489f0), (arms[5]+13, 0x2ce2ce0), (0x2bef33a, 0x2913750)]:
        inst = m.raw(im, site, 5)
        require(inst[0] == 0xe8 and site+5+struct.unpack_from("<i", inst, 1)[0] == dest, "vote edge")
        edges.append(dict(site=site, row=rows[dest], context=m.raw(im, site-16, 48).hex()))
    require(calls[0]["parent"] == edges[0]["row"] == calls[1]["parent"], "collector identity")
    consumer = dict(row=outer, table=cells, arms=arms, calls=edges,
                    dispatch=m.raw(im, 0x2bef0a0, 0x2bef10b-0x2bef0a0).hex())
    print("consumer", hex(outer["start"]), "arms", [hex(a) for a in arms])
    return bodies, dict(target_sha256=c.TARGET, records=records, controls=controls, closure=closure,
                        consumer=consumer, callers=calls, helpers=compared, slots=c.slots(im), location=loc.hex(), filename=name.hex())


if __name__ == "__main__":
    source = Path.cwd()/"research/work-items/RE-010-i3919-exchange-vote-outcomes/census.py"
    spec = importlib.util.spec_from_file_location("vote", source)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    c, require = m.c, m.require
    first, second = map(Path, sys.argv[1:3])
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    build = read_build(first)
    require(first.resolve() != second.resolve() and build == read_build(second), "repeat build")
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    bodies, doc = check(im, rows, *build)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[3:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)
