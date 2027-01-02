"""RE-004 #3908. Check the concrete spot converter and both called symbols."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
prior = HERE.with_name("RE-004-node115-spot-batch-linked")
L = runpy.run_path(str(prior / "verify.py"))
S = runpy.run_path(str(HERE.with_name("RE-004-node115-spot-slot-collection") / "census.py"))
P, D, Q, Image, sha, check = (L[k] for k in ("P", "D", "Q", "Image", "sha", "check"))
C, R, T = 0x23e0c90, 0x24c6ea0, 0x22bb2f0
MEMCMP = 0x64dfb50
OUT, POLL, FIND, BATCH = (L[k] for k in ("OUTER", "POLL", "FIND", "BATCH"))
roles = L["ROLES"]
roles[P["DROP"]] = "drop_in_place$LT$linked..Orders"
roles.update({C: "convert", R: "16binary_search_by17h", T: "BTreeSet",
              BATCH: "spec_from_iter_nested"})


def objects(folder):
    objs, elfs = {}, []
    for path in sorted(folder.glob("linked.linked*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        elfs.append(obj)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for va, role in roles.items():
                if role not in sym.name or (va == C and sym.name != role):
                    continue
                if va in (T, BATCH) and "9from_iter17h" not in sym.name:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                if va == P["INNER"] and va in objs:
                    check(objs[va][1] == sym.name and objs[va][2].data() == sec.data(), "inner copies")
                    continue
                check(va not in objs and sym["st_value"] == 0 and
                      sym["st_size"] == len(sec.data()), "symbol extent " + role)
                objs[va] = (obj, sym.name, sec)
    check(objs.keys() == roles.keys(), "missing symbol " + str(roles.keys() - objs.keys()))
    return objs, elfs


def edges(node, model, objs, addresses, va, fields, bases):
    addr = addresses[va]
    code, raw = model.code(addr), objs[va][2].data()
    check(len(code) == len(raw), "linked extent")
    instructions = {i.address: i for i in node.instructions(va)}
    out = []
    for f, dest in zip(fields, bases, strict=True):
        off = f["offset"]
        if dest not in objs:
            continue
        check(va+off-1 in instructions, "edge instruction offset")
        ins = instructions[va+off-1]
        check(ins.mnemonic in ("call", "jmp") and Q["direct"](ins) == dest, "node edge")
        actual = addr+off+4+struct.unpack_from("<i", code, off)[0]
        check(code[off-1] == raw[off-1] and actual in addresses.get(("copies", dest), {addresses[dest]}),
              "linked edge")
        out.append([hex(va+off-1), hex(dest), hex(addr+off-1), hex(actual)])
    return out


def trace(node, im, folder):
    objs, elfs = objects(folder)
    model = Image(folder / "linked")
    table = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    links = {s.name: s["st_value"] for s in table.iter_symbols()}
    addresses = {va: links[name] for va, (_, name, _) in objs.items()}
    inner = P["INNER"]
    copies = {s["st_value"] for s in table.iter_symbols() if s.name == objs[inner][1]}
    addresses[("copies", inner)] = copies
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    kind, add = L["dynamic"](node)[MEMCMP]
    check((kind & 0xffffffff, add) == (6, 0) and
          elf.get_section(dyn["sh_link"]).get_symbol(kind >> 32).name == "memcmp", "GLOB_DAT")
    fde, = [f for f in S["base"].eh_frame_records(im.blob, im.sections)[1] if f["start"] == T]
    snapshot, detail = S["compare"](im, elfs, objs[T][0], objs[T][1], fde)
    check(snapshot == (S["HERE"]/"bodies.bin").read_bytes(), "prior slot body")
    records, blob = [], bytearray()
    for va in (C, R, T, POLL, FIND, BATCH, P["DROP"], P["INNER"], P["TREE"]):
        obj, name, sec = objs[va]
        raw, target = sec.data(), node.code(va)
        fields = list(D["relocations"](obj, sec))
        check(len(raw) == len(target), "extent")
        if va in (C, R):
            expected = ([(93, 9, "memcmp"), (263, 4, objs[R][1]), (466, 4, objs[T][1])]
                        if va == C else [(n, 9, "memcmp") for n in [68, 224, 266, 365, 408]])
            check([(f["offset"], f["kind"], f["symbol"]) for f in fields] == expected, "RELA")
            bases = [MEMCMP, R, T] if va == C else [MEMCMP]*5
            check(raw[90:93] == bytes.fromhex("4c8b35") if va == C else
                  all(raw[n-2:n] == b"\xff\x15" for n, _, _ in expected), "memcmp instruction")
        elif va == T:
            bases = S["DEST"]
        else:
            bases = P["bindings"](va, fields, objs)
        check(all(f["addend"] == -4 for f in fields), "addend")
        placed = D["verify_section"](node, sec, va, ".text", fields, bases)
        masks = [{k: v for k, v in f.items() if k != "symbol"} for f in fields]
        metrics = P["compare"](raw, target, masks)
        check(metrics["relocation_qualified"], "raw comparison")
        addr = addresses[va]
        check(node.cfi(va).rstrip(b"\0") == model.cfi(addr).rstrip(b"\0"), "CFI")
        check(node.sites(va) == model.sites(addr), "LSDA")
        action = P["action_record"](node, va)
        check(action == P["action_record"](model, addr), "action")
        local = edges(node, model, objs, addresses, va, fields, bases)
        rec = dict(**node.frame(va), name=name, source_offset=len(blob), fields=fields,
                   targets=list(map(hex, bases)), edges=local, linked_address=hex(addr),
                   source_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                   node_cfi=node.cfi(va).hex(), compiled_cfi=model.cfi(addr).hex(),
                   sites=node.sites(va), action=action, **metrics)
        if va == C:
            twins = {}
            for match in S["twins"](im, raw, masks):
                start = int(match, 16)
                data = node.code(start)
                check(len(data) == len(raw), "twin extent")
                twins[match] = [hex(start+off+4+struct.unpack_from("<i", data, off)[0])
                                for off, _, _ in expected]
            check(twins["0x23e0a30"] == twins[hex(C)] == rec["targets"], "same destinations")
            rec["shape_matches"] = twins
        records.append(rec)
        blob.extend(raw)
    gaps = []
    for va in roles.keys() - {r["start"] for r in records}:
        obj, name, sec = objs[va]
        raw = sec.data()
        gaps.append(dict(start=va, name=name, source_length=len(raw), source_hex=raw.hex(),
                         target_length=len(node.code(va)), target_sha256=sha(node.code(va)),
                         fields=list(D["relocations"](obj, sec))))
    outer = objs[OUT][2].data()
    off, = [f["offset"] for f in D["relocations"](objs[OUT][0], objs[OUT][2])
            if f["symbol"] == objs[C][1] and f["kind"] == 4 and f["addend"] == -4]
    check(off == 0xcf and outer[off-1] == 0xe8, "outer call")
    caller = edges(node, model, objs, addresses, OUT, [{"offset": off}], [C])
    check(int(caller[0][0], 16) == 0x22b3e0e, "caller offset")
    return bytes(blob), dict(records=records, snapshot=detail, caller=caller,
                             uncredited=sorted(gaps, key=lambda r: r["start"]))


def main(out, generate):
    node = Image(Q["NODE"])
    im = S["base"].ref.x.load_image(expected=Q["SHA"])
    blob, report = trace(node, im, out/"a")
    check((blob, report) == trace(node, im, out/"b"), "build drift")
    changed, _ = objects(out/"changed")
    raw = changed[T][2].data()
    original = (S["HERE"]/"bodies.bin").read_bytes()
    diff = [[i, a, b] for i, (a, b) in enumerate(zip(original, raw, strict=True)) if a != b]
    check(diff == [[0x1e7, 1, 0], [0x3cc, 1, 0]], "exclusion byte " + str(diff))
    obj, _, sec = changed[T]
    fields = list(D["relocations"](obj, sec))
    def signature(records):
        return [dict(f, symbol=f["symbol"].split(".llvm.")[0]) for f in records]
    check(signature(fields) == signature(report["records"][2]["fields"]), "negative fields")
    placed = D["apply"](raw, T, fields, S["DEST"])
    check([i for i, (a, b) in enumerate(zip(placed, node.code(T), strict=True)) if a != b]
          == [0x1e7, 0x3cc], "negative placement")
    report.update(node_sha256=Q["SHA"], negative=dict(source_sha256=sha(raw), edits=diff))
    for name, value in [("bodies.bin", blob), ("records.json", (json.dumps(report, indent=2)+"\n").encode())]:
        if generate:
            (HERE/name).write_bytes(value)
        check((HERE/name).read_bytes() == value, "stale " + name)
    print("RE-004 #115", Q["SHA"], "two builds agree", sha(blob))
    for r in report["records"]:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw,",
              len(r["fields"]), "placements,", len(r["edges"]), "linked local edges, CFI/LSDA agree")
    for r in report["uncredited"]:
        print("uncredited", hex(r["start"]), r["source_length"], "vs", r["target_length"])
    print("outer -> converter", report["caller"])
    print("shape matches", report["records"][0]["shape_matches"])
    print("wrong exclusion value rejected", diff)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
