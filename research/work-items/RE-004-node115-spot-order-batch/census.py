"""RE-004 #3908. Check both unwind transfers and the connected Rust specializations."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / "research/work-items"
BOOKS = PACKETS / "RE-004-node115-spot-pair-books/census.py"
B = runpy.run_path(str(BOOKS))
D, Q = B["D"], B["Q"]
Image, sha, check, compare = (B[k] for k in ("Image", "sha", "check", "compare"))
BATCH, OUTER, POLL = 0x2359710, 0x22b3d40, 0x2315e80
DROP, INNER, TREE = 0x22fe930, 0x2313440, 0x2444c50
CONVERT, FIND = 0x23e0c90, 0x26f5c10
SYMBOLS = {
    BATCH: "6gather17h",
    DROP: "drop_in_place$LT$core..iter..adapters..flatten..FlatMap",
    OUTER: "8rollover17h",
    POLL: "17and_then_or_clear17h",
    INNER: "drop_in_place$LT$core..option..Option$LT$core..iter..adapters..map..Map",
    TREE: "10dying_next17h",
    B["RESERVE"]: B["ROLES"][B["RESERVE"]],
    B["GROW"]: B["ROLES"][B["GROW"]],
    CONVERT: "7convert17h",
    FIND: "5batch4find17h",
}
SLOTS = dict(B["SLOTS"], panic_in_cleanup=(0x64df4c0, 0x1680cab),
             unwrap_failed=(0x64df830, 0x1680c10))
LOCATIONS = {OUTER: [0x642d210], POLL: [0x644ac08]*2, TREE: [0x642fba8, 0x642fc20]}


def inputs(path):
    objs = {}
    for p in sorted(path.glob("batch.batch*.rcgu.o")):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for va, role in SYMBOLS.items():
                if role in sym.name:
                    sec = obj.get_section(sym["st_shndx"])
                    check(va not in objs and not sym["st_value"] and
                          len(sec.data()) == sym["st_size"], "ambiguous symbol or extent")
                    objs[va] = (obj, sym.name, sec)
    check(objs.keys() == SYMBOLS.keys(), "missing specialization")
    return objs


def bindings(va, fields, objs):
    direct = {key: addr for addr, (_, name, sec) in objs.items() for key in (name, sec.name)}
    slots = {key: slot for key, (slot, _) in SLOTS.items()}
    slots["memcpy"] = 0x64df508
    locs = iter(LOCATIONS.get(va, []))
    bases = []
    for f in fields:
        label = f["symbol"]
        if label in direct:
            kind, base = 4, direct[label]
        elif label in slots:
            kind, base = 9, slots[label]
        elif label == "_Unwind_Resume":
            kind, base = 4, 0x63f0a50
        elif "anon." in label:
            kind, base = 2, next(locs)
        else:
            base, = [addr for role, addr in slots.items() if role in label]
            kind = 9
        check(f["kind"] == kind and f["addend"] == -4, "unexpected operand")
        bases.append(base)
    check(not list(locs), "missing location")
    return bases


def partial(node, model, addr, raw, fields, bases):
    target = node.code(BATCH)
    check((len(raw), len(target)) == (597, 601), "collector extent")
    # Compare a prefix for localization only. Keep the entire unmodified body.
    cut = 0x1cd
    prefix = [f for f in fields if f["offset"] < cut]
    check(len(prefix) == 12 and D["apply"](raw, BATCH, prefix, bases[:12])[:cut]
          == target[:cut], "normal path or allocation failure")
    check(target[0x1ea:0x1ec] == b"\xeb\x1a" and target[0x219:0x21b] == b"\xeb\0",
          "target landing jumps")
    # All references after the two extra landing-pad branches move by 2 or 4.
    operands = []
    for f, base in zip(fields, bases, strict=True):
        offset = f["offset"]
        dest = offset + 2*(offset >= 0x1ea) + 2*(offset >= 0x217)
        check(BATCH + dest + 4 + struct.unpack_from("<i", target, dest)[0] == base,
              "target call operand")
        operands.append(dest)
    check(bases.count(DROP) == 2 and bases.count(OUTER) == 2, "batch dependencies")
    ts, ms = node.sites(BATCH)[0], model.sites(addr)[0]
    check([s[:3] for s in ts if s[0] in (23, 182, 221, 443)] ==
          [[23,10,518], [182,11,539], [221,27,537], [443,16,490]], "target unwind routing")
    check([s[:3] for s in ms if s[0] in (23, 182, 443)] ==
          [[23,10,516], [182,66,535], [443,16,516]], "probe unwind routing")
    check(len(fields) == 23 and len(ts) == 14 and len(ms) == 13, "call-site counts")
    check(node.cfi(BATCH).rstrip(b"\0") == model.cfi(addr).rstrip(b"\0"), "collector CFI")
    # Check cleanup instructions in sequence, without normalizing away the two branches.
    def ops(code):
        return [(i.address, i.mnemonic, i.op_str if not i.mnemonic.startswith(("j", "call")) else "")
                for i in Q["MD"].disasm(code[cut:], cut)]
    extra = [0x1ea, 0x219]
    check([(m, op) for i,m,op in ops(target) if i not in extra] ==
          [(m, op) for i,m,op in ops(raw)], "unexpected cleanup instruction")
    diffs = [i for i, (a,b) in enumerate(zip(raw, target)) if a != b]
    return dict(qualified=False, prefix_end=cut, target_operand_offsets=operands,
                common_positions_equal=len(raw)-len(diffs), positional_differences=diffs,
                missing_tail=len(target)-len(raw), target_tail=target[cut:].hex())


def action_record(image, va):
    """Follow the only action index referenced by these call sites."""
    sites, text = image.sites(va)
    indexes = {row[3] for row in sites if row[3]}
    if not indexes:
        check(not text or text.startswith("ffff"), "unexpected type encoding")
        return None
    header = bytes.fromhex(text)
    check(indexes == {1} and header[:2] == bytes.fromhex("ff9b"), "action index")
    offset, after = Q["uleb"](header, 2, len(header))
    types = after + offset
    check(len(header) + 2 <= types, "action overlaps type base")
    addr = image.frame(va)["lsda"]
    extra = image.read(addr + len(header), types + 1 - len(header), ".gcc_except_table")
    # SLEB -1, SLEB 0 and the empty exception specification at the type base.
    check(extra[:2] == b"\x7f\0" and extra[2:] == bytes(len(extra)-2), "LSDA action")
    return dict(type_base=types, action_and_spec=extra.hex())


def analyze(node, path):
    model = Image(path / "batch")
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    linked = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = inputs(path)
    blob, rows = bytearray(), []
    for va in SYMBOLS:
        obj, name, sec = objs[va]
        raw, target = sec.data(), node.code(va)
        if va in (CONVERT, FIND):
            rows.append(dict(start=va, name=name, source_length=len(raw),
                             target_length=len(target), status="unmatched dependency"))
            continue
        addr = linked[name]
        check(len(raw) == len(model.code(addr)), "source FDE")
        node.instructions(va)
        fields = list(D["relocations"](obj, sec))
        bases = bindings(va, fields, objs)
        record = dict(**node.frame(va), name=name, source_offset=len(blob),
                      source_length=len(raw), source_sha256=sha(raw), target_sha256=sha(target),
                      fields=fields, destinations=list(map(hex, bases)),
                      cfi=node.cfi(va).hex(), compiled_cfi=model.cfi(addr).hex(),
                      sites=node.sites(va), compiled_sites=model.sites(addr),
                      action=action_record(node, va), compiled_action=action_record(model, addr))
        if va == BATCH:
            record.update(partial(node, model, addr, raw, fields, bases))
            check(record["action"]["type_base"] == 88 and
                  record["compiled_action"]["type_base"] == 84, "different LSDA lengths")
        else:
            check(len(raw) == len(target), "target FDE")
            placed = D["verify_section"](node, sec, va, ".text", fields, bases)
            masks = [{k: v for k,v in f.items() if k != "symbol"} for f in fields]
            record.update(compare(raw, target, masks), placed_sha256=sha(placed))
            check(record["relocation_qualified"], "not qualified")
            check(node.cfi(va).rstrip(b"\0") == model.cfi(addr).rstrip(b"\0"), "CFI")
            check(node.sites(va) == model.sites(addr), "LSDA call sites")
            check(record["action"] == record["compiled_action"], "action or empty spec")
            if va == DROP:
                record["matches"] = [hex(a) for a, fs in node.frames.items()
                                     if fs[0]["end"]-a == len(raw) and
                                     compare(raw, node.code(a), masks)["relocation_qualified"]]
                check(bases == [0x64df4a0, INNER, INNER, INNER, 0x63f0a50, 0x64df4c0],
                      "outer drop graph")
        rows.append(record)
        blob.extend(raw)
    return bytes(blob), rows


WINDOW_PREFIX = "node115-re004-spot-order-batch-"


def final_collector(node, path, previous):
    model = Image(path / "orders")
    linked = {s.name: s["st_value"] for s in
              ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab").iter_symbols()}
    objects = {}
    hits = []
    for p in sorted(path.glob("orders.orders*.rcgu.o")):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            if "9from_iter17h" in sym.name and "SpecFromIterNested" in sym.name:
                hits.append((elf, sym, sec))
            if sym["st_value"] == 0 and sym["st_size"] == len(sec.data()):
                objects[sym.name] = objects[sec.name] = (elf, sym, sec)
    (elf, sym, sec), = hits
    addr = linked[sym.name]
    raw, target = sec.data(), node.code(BATCH)
    check(not sym["st_value"] and len(raw) == len(target) == sym["st_size"]
          == len(model.code(addr)) == 601, "collector extents")
    fields = list(D["relocations"](elf, sec))
    bases = [int(value,16) for value in previous[0]["destinations"]]
    # Resolve local drop and reserve symbols separately in the new build.
    helpers = {r["start"]:r for r in previous[1:-2]}
    roles = {OUTER: "6orders4read17h", DROP: "drop_in_place$LT$orders..Orders",
             INNER: SYMBOLS[INNER], B["RESERVE"]: SYMBOLS[B["RESERVE"]]}
    roles.update({a: label for label,(a,_) in SLOTS.items()})
    roles.update({0x64df508: "memcpy", 0x63f0a50: "_Unwind_Resume"})
    checked = {}
    for f, base in zip(fields, bases, strict=True):
        label = f["symbol"]
        kind = 4 if base in helpers or base == 0x63f0a50 else 9
        check(roles[base] in label and f["kind"] == kind and f["addend"] == -4,
              "collector operand role")
        if base not in helpers or label in checked:
            continue
        obj, symbol, body = objects[label]
        checked[label] = dict(size=len(body.data()), sha256=sha(body.data()))
        if base == OUTER:
            check(len(body.data()) != len(node.code(OUTER)), "adapter is a separate model")
            continue
        check(sha(body.data()) == helpers[base]["source_sha256"], "changed helper bytes")
        refs = list(D["relocations"](obj, body))
        for actual, expected in zip(refs, helpers[base]["fields"], strict=True):
            check(all(actual[k] == expected[k] for k in ("offset", "kind", "addend")),
                  "helper operand drift")
        check(model.cfi(linked[symbol.name]).rstrip(b"\\0") == node.cfi(base).rstrip(b"\\0")
              and model.sites(linked[symbol.name]) == node.sites(base), "helper unwind")
    placed = D["verify_section"](node, sec, BATCH, ".text", fields, bases)
    masks = [{k:v for k,v in f.items() if k != "symbol"} for f in fields]
    metrics = compare(raw, target, masks)
    check(metrics["relocation_qualified"], "collector")
    matches = [a for a, fs in node.frames.items() if fs[0]["end"]-a == len(raw)
               and compare(raw, node.code(a), masks)["relocation_qualified"]]
    check(matches == [BATCH], "collector twin")
    check(node.cfi(BATCH).rstrip(b"\\0") == model.cfi(addr).rstrip(b"\\0")
          and node.sites(BATCH) == model.sites(addr)
          and action_record(node,BATCH) == action_record(model,addr), "collector unwind")
    for offset in (0x21,0xc1):
        check(target[offset:offset+5] in (bytes.fromhex("837c245001"),bytes.fromhex("837c243801")),
              "tag comparison")
        changed = bytearray(raw)
        changed[offset+4] = 0
        check(not compare(changed,target,masks)["relocation_qualified"], "zero tag")
    return raw, dict(**node.frame(BATCH), name=sym.name, source_offset=0,
                     source_body_sha256=sha(raw), target_body_sha256=sha(target),
                     placed_sha256=sha(placed), relocations=masks, helpers=checked,
                     symbols=[f["symbol"] for f in fields], targets=list(map(hex,bases)),
                     cfi=model.cfi(addr).hex(), sites=model.sites(addr),
                     action=action_record(model,addr), masked_matches=matches, **metrics)


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    code, evidence = [str((HERE / f).relative_to(ROOT)) for f in ("bodies.bin","census.json")]
    check(r["start"] == BATCH and r["bytes"] == 601 and r["relocation_qualified"],
          "only the full order collector")
    window = dict(id=WINDOW_PREFIX+"2359710", label="Spot order batch by pair and owner (0x2359710)",
                  component="assets", target="node115", start=BATCH, end=r["end"],
                  target_body_sha256=r["target_body_sha256"],
                  source=dict(path=code, offset=0, length=601, encoding="binary",
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE and rustc STT_FUNC with matching CFI and LSDA",
                  evidence=evidence, relocations=dict(path=evidence,pointer=["records",0,"relocations"]))
    return dict(windows=[window],evidence_sha256={code:bodies_sha,evidence:census_sha})


def main(out, generate):
    node = Image(Q["NODE"])
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    refs = {a:(kind, add) for a,kind,add in struct.iter_unpack("<QQq",dyn.data())}
    for slot, addr in SLOTS.values():
        check(refs[slot] == (8,addr), "GOT target")
    k, zero = refs[0x64df508]
    check((k & 0xffffffff, zero) == (6, 0) and
          elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name == "memcpy", "copy import")
    locations = {}
    for loc in {a for group in LOCATIONS.values() for a in group}:
        kind, ptr = refs[loc]
        check(kind == 8, "Location path")
        length,line,col = struct.unpack("<QII",node.read(loc+8,16,".data.rel.ro"))
        locations[hex(loc)] = [node.read(ptr,length,".rodata").decode().split("/z_vendor/")[-1],line,col]
    caller = {i.address:i for i in node.instructions(0x2bb33a0)}
    for a, dest in [(0x2bb350a,0x234c8e0),(0x2bb35d7,BATCH)]:
        check(Q["direct"](caller[a]) == dest and caller[a].mnemonic == "call", "caller")
    blob, rows = analyze(node,out/"a")
    check((blob,rows) == analyze(node,out/"b"), "second build drift")
    raw, final = final_collector(node, out/"a", rows)
    check((raw, final) == final_collector(node, out/"b", rows), "final build drift")
    for record in rows:
        if "source_offset" in record:
            record["source_offset"] += len(raw)
    blob = raw + blob
    result = dict(target_sha256=Q["SHA"], caller=hex(0x2bb33a0), slots=SLOTS,
                  context={hex(a):i.bytes.hex() for a,i in caller.items() if 0x2bb355f<=a<=0x2bb35dc},
                  locations=locations, external=D["external_edges"](node), records=[final,*rows])
    for name, data in [("bodies.bin",blob),("census.json",(json.dumps(result,indent=2)+"\n").encode())]:
        if generate:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, "stale " + name)
    print("RE-004 #115",Q["SHA"],"two builds agree",sha(blob))
    print("0x2359710", final["raw_equal_bytes"], "/ 601 raw, 23 placements, CFI, LSDA, unique, zero tags rejected")
    print("Prior 0x2359710 NOT qualified, 597 vs 601, placed prefix 461, LSDA routing differs")
    for r in rows[1:-2]:
        print(hex(r["start"]),r["raw_equal_bytes"],"/",r["bytes"],"raw,",
              len(r["fields"]),"placements, CFI and LSDA call sites agree")
    print("Outer drop masked hits",rows[1]["matches"])
    print("Controls rejected shifts, bit changes and redirected references on seven complete bodies")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out",type=Path)
    parser.add_argument("--generate",action="store_true")
    args = parser.parse_args()
    main(args.out,args.generate)
