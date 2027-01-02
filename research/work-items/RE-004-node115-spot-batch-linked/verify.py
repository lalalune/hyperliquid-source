"""RE-004 #3908. Trace the same object graph in the linked probe and node 115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
previous = HERE.with_name("RE-004-node115-spot-order-batch")
P = runpy.run_path(str(previous / "census.py"))
D, Q, Image, sha, check = (P[k] for k in ("D", "Q", "Image", "sha", "check"))
BATCH, OUTER, POLL, FIND, CONVERT = (P[k] for k in ("BATCH", "OUTER", "POLL", "FIND", "CONVERT"))
ROLES = P["SYMBOLS"].copy()
ROLES[BATCH] = "9from_iter17h"
ROLES[FIND] = "12get_index_of17h"
P["SLOTS"]["panic_const_add_overflow"] = (0x64df520, 0x1681da0)
P["LOCATIONS"][FIND] = [0x64379f0, 0x6437a08, 0x6437880, 0x64379d8]


def objects(path):
    result = {}
    for p in path.glob("linked.linked*.rcgu.o"):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for va, role in ROLES.items():
                if role not in sym.name:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(va not in result and sym["st_value"] == 0 and
                      sym["st_size"] == len(sec.data()), "symbol extent " + role)
                result[va] = (obj, sym.name, sec)
    check(result.keys() == ROLES.keys(), "missing body")
    return result


def dynamic(image):
    elf = ELFFile(io.BytesIO(image.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    refs = {}
    for a, kind, add in struct.iter_unpack("<QQq", dyn.data()):
        check(a not in refs, "duplicate dynamic relocation")
        refs[a] = (kind, add)
    for slot, dest in P["SLOTS"].values():
        check(refs[slot] == (8, dest), "GOT")
    k, add = refs[0x64df508]
    check((k & 0xffffffff, add) == (6, 0) and
          elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name == "memcpy", "copy")
    return refs


def location(image, refs, va):
    kind, ptr = refs[va]
    check(kind == 8, "path relocation")
    n, line, col = struct.unpack("<QII", image.read(va+8, 16, ".data.rel.ro"))
    name = image.read(ptr, n, ".rodata").decode()
    return [name.split("/z_vendor/")[-1], line, col]


def trace(node, directory):
    model = Image(directory / "linked")
    objs = objects(directory)
    table = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    links = {s.name: s["st_value"] for s in table.iter_symbols()}
    addresses = {va: links[sym] for va, (_, sym, _) in objs.items()}
    refs = dynamic(node)
    rows, blob = [], bytearray()
    for va in ROLES:
        obj, name, sec = objs[va]
        raw, target = sec.data(), node.code(va)
        addr = addresses[va]
        linked = model.code(addr)
        check(len(linked) == len(raw), "linked extent")
        if va == CONVERT:
            check(len(raw) != len(target), "revisit owner conversion")
            gap = dict(name=name, source_length=len(raw), target_length=len(target),
                       source_sha256=sha(raw), target_sha256=sha(target), status="unmatched")
            continue
        check(len(target) == len(raw), "target extent")
        fields = list(D["relocations"](obj, sec))
        bases = P["bindings"](va, fields, objs)
        placed = D["verify_section"](node, sec, va, ".text", fields, bases)
        masks = [{k: v for k, v in f.items() if k != "symbol"} for f in fields]
        metrics = P["compare"](raw, target, masks)
        check(metrics["relocation_qualified"], "raw comparison")
        instructions = {i.address: i for i in node.instructions(va)}
        edges, sites = [], {}
        for f, dest in zip(fields, bases, strict=True):
            off = f["offset"]
            if dest in objs:
                ins = instructions[va+off-1]
                check(ins.mnemonic in ("call", "jmp") and Q["direct"](ins) == dest, "node edge")
                check(linked[off-1] == raw[off-1] and
                      addr + off + 4 + struct.unpack_from("<i", linked, off)[0] == addresses[dest],
                      "linker changed local edge")
                edges.append([hex(va+off-1), hex(dest), hex(addr+off-1), hex(addresses[dest])])
            elif f["kind"] == 2:
                sites[hex(dest)] = location(node, refs, dest)
        if va in (BATCH, OUTER, POLL):
            callee, count = {BATCH: (OUTER, 2), OUTER: (POLL, 3), POLL: (FIND, 3)}[va]
            check(bases.count(callee) == count, "wrong poll or lookup multiplicity")
        check(node.cfi(va).rstrip(b"\0") == model.cfi(addr).rstrip(b"\0"), "CFI")
        check(node.sites(va) == model.sites(addr), "LSDA call sites")
        action = P["action_record"](node, va)
        check(action == P["action_record"](model, addr), "action")
        rows.append(dict(**node.frame(va), name=name, source_offset=len(blob),
                         source_sha256=sha(raw), target_sha256=sha(target),
                         placed_sha256=sha(placed), fields=fields, targets=list(map(hex, bases)),
                         linked_address=hex(addr), edges=edges, locations=sites,
                         cfi=node.cfi(va).hex(), compiled_cfi=model.cfi(addr).hex(),
                         sites=node.sites(va), action=action, **metrics))
        blob.extend(raw)
    return bytes(blob), rows, gap


def negative(node, directory):
    # Same semantics, different evaluation order for slab and map.
    objs = objects(directory)
    obj, name, sec = objs[POLL]
    raw, target = sec.data(), node.code(POLL)
    fields = list(D["relocations"](obj, sec))
    masks = [{k: v for k, v in f.items() if k != "symbol"} for f in fields]
    metrics = P["compare"](raw, target, masks)
    check(len(raw) == len(target) and not metrics["relocation_qualified"], "nested poll accepted")
    for va in (FIND, OUTER, BATCH):
        elf, _, body = objs[va]
        fs = list(D["relocations"](elf, body))
        D["verify_section"](node, body, va, ".text", fs, P["bindings"](va, fs, objs))
    return dict(name=name, raw=raw.hex(), fields=fields, **metrics)


def main(out, generate):
    node = Image(Q["NODE"])
    caller = {i.address: i for i in node.instructions(0x2bb33a0)}[0x2bb35d7]
    check(Q["direct"](caller) == BATCH, "preprocessing call")
    blob, rows, gap = trace(node, out / "a")
    check((blob, rows, gap) == trace(node, out / "b"), "second build")
    bad = negative(node, out / "nested")
    data = dict(node_sha256=Q["SHA"], entry_call=caller.bytes.hex(), slots=P["SLOTS"],
                external=D["external_edges"](node), records=rows, gap=gap, negative=bad)
    for name, value in [("bodies.bin", blob), ("records.json", (json.dumps(data, indent=2)+"\n").encode())]:
        if generate:
            (HERE / name).write_bytes(value)
        check((HERE / name).read_bytes() == value, "stale " + name)
    print("RE-004 #115", Q["SHA"], "two builds agree", sha(blob))
    for r in rows:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw,",
              len(r["fields"]), "placements,", len(r["edges"]), "linked local edges, CFI/LSDA agree")
    print(sum(r["raw_equal_bytes"] for r in rows), "/", len(blob), "raw,",
          sum(len(r["fields"]) for r in rows), "placements,",
          sum(len(r["edges"]) for r in rows), "linked local edges")
    print("Nested 1536-byte poll rejected,", bad["raw_equal_bytes"], "raw equal")
    print("Owner conversion unmatched", gap["source_length"], "vs", gap["target_length"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
