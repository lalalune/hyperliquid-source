"""RE-001 / #3914. Compare whole compiler sections and place the caller's two open fields."""
import argparse
import json
import re
import struct
import sys
from pathlib import Path

import capstone

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import parse_cie

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRITER, CALLER, ENTRY = 0x41d4c70, 0x38d2ef0, 0x46dba10
# .eh_frame record VAs, checked against both the CIE and the start/range in each FDE.
FDE = {WRITER: 0x129670c, CALLER: 0x121e9b0, ENTRY: 0x12bcdf0,
       0x41d3a50: 0xe7ef3c, 0x46c9450: 0xef529c, 0x41d3f60: 0x12964d8,
       0x3d50270: 0xe5e444, 0x3d517e0: 0xe5e5d0, 0x635de30: 0x102d9c8}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def chunk(data, section):
    at = section["offset"]
    return data[at:at + section["size"]]


def string(table, offset):
    return table[offset:table.index(0, offset)].decode()


def extract(path):
    """Select by the symbol and the relocation to the derived vault serializer, not by size."""
    data = path.read_bytes()
    require(data[16:20] == b'\x01\x00\x3e\x00', "ELF64 x86-64 ET_REL")
    rows = sections(data)
    sec = {s["name"]: chunk(data, s) for s in rows}
    syms = list(struct.iter_unpack("<IBBHQQ", sec[".symtab"]))
    names = [string(sec[".strtab"], n) if n else rows[k]["name"] if info & 15 == 3 else ""
             for n, info, _, k, _, _ in syms]
    for symbol, (_, info, _, idx, value, size) in zip(names, syms):
        if not idx or info & 15 != 2 or "rmp_serde6encode11write_named" not in symbol:
            continue
        name = rows[idx]["name"]
        body = sec[name]
        require(value == 0 and size == len(body) and name == ".text." + symbol, "full STT_FUNC")
        rels = [dict(offset=o, width=4, kind=i & 0xffffffff, addend=a, symbol=names[i >> 32])
                for o, i, a in struct.iter_unpack("<QQq", sec[".rela" + name])]
        if any("CreateVault" in r["symbol"] for r in rels):
            yield dict(symbol=symbol, source_hex=body.hex(), source_sha256=digest(body),
                       length=size, relocations=rels,
                       exception_section=sec[".gcc_except_table." + symbol].hex())


def object_record(paths):
    matches = [r for f in paths for r in extract(f)]
    require(len(matches) == 1, "expected exactly one vault writer")
    return matches[0]


def frame(data, start):
    f = FDE[start]
    length, delta, rel, size = struct.unpack_from("<IIii", data, f)
    c = f + 4 - delta
    cie = parse_cie(data, c, c + 8, c + 4 + struct.unpack_from("<I", data, c)[0], 0, 0)
    require(cie["fde_encoding"] == 0x1b and f + 8 + rel == start and size > 0, "FDE")
    aug = data[f + 16]
    require(aug == (4 if cie["lsda_encoding"] else 0), "FDE augmentation")
    lsda = f + 17 + struct.unpack_from("<i", data, f + 17)[0] if aug else None
    return dict(start=start, end=start + size, fde=f, cie=c, lsda=lsda,
                record_hex=data[f:f + 4 + length].hex())


def disasm(body, start):
    ins = list(MD.disasm(body, start))
    require(sum(i.size for i in ins) == len(body), "complete disassembly")
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm in starts,
                    "branch boundary")
    return ins


def registry():
    root = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    found = {}
    for path in [None, *root["shards"]]:
        shard = json.loads((ROOT / path).read_bytes()) if path else root
        for w in shard["windows"]:
            if w["start"] < WRITER + 574 and w["end"] > WRITER:
                raise ValueError("new registry overlap: " + w["id"])
            if w["start"] in FDE:
                found[w["start"]] = w
    print(f"Registry checked inline and {len(root['shards'])} shards, no writer overlap")
    return found


def unique_writer(data, text, body, rels):
    # Search without consulting the caller, testing every fixed byte after a prefix hit.
    pos, end = text["offset"], text["offset"] + text["size"]
    prefix = body[:min(r["offset"] for r in rels)]
    matches = []
    while (pos := data.find(prefix, pos, end)) != -1:
        if pos + len(body) <= end and compare(body, data[pos:pos+len(body)], rels)["relocation_qualified"]:
            matches.append(pos + text["address"] - text["offset"])
        pos += 1
    require(matches == [WRITER], "writer uniqueness")
    return matches[0]


def imports(data, sec):
    strings = chunk(data, sec[".dynstr"])
    symbols = [string(strings, n) for n, *_ in struct.iter_unpack("<IBBHQQ", chunk(data, sec[".dynsym"]))]
    found = {}
    for section in [".rela.dyn", ".rela.plt"]:
        for slot, info, addend in struct.iter_unpack("<QQq", chunk(data, sec[section])):
            sym, kind = symbols[info >> 32], info & 0xffffffff
            if (sym, kind) in [("memcpy", 6), ("_Unwind_Resume", 7)] or slot == 0x64df4a0:
                require(slot not in found, "duplicate dynamic slot")
                found[slot] = [kind, sym, addend]
    require(found == {0x64df508: [6, "memcpy", 0], 0x64ee178: [7, "_Unwind_Resume", 0],
                      0x64df4a0: [8, "", 0x635de30]}, "dynamic bindings")
    return found


def place(start, raw, target, rels, bindings):
    metrics = compare(raw, target, rels)
    require(metrics["relocation_qualified"], "non-relocation difference")
    require(len(rels) == len(bindings), "relocation count")
    linked = bytearray(raw)
    sites = []
    for r, (role, dest) in zip(rels, bindings, strict=True):
        off = r["offset"]
        got = dest in (0x64df4a0, 0x64df508)
        opcode = b'\xff\x15' if got else b'\xe8'
        require(role in r["symbol"] and (r["kind"], r["width"], r["addend"]) ==
                (9 if got else 4, 4, -4), "symbol or relocation kind")
        require(raw[off-len(opcode):off] == opcode and raw[off:off+4] == bytes(4), "call operand")
        struct.pack_into("<i", linked, off, dest - start - off - 4)
        sites.append(dict(site=start + off - len(opcode), destination=dest,
                          encoded=linked[off:off+4].hex(), symbol=r["symbol"]))
    require(linked == target, "placed bytes")
    return dict(comparison=metrics, placements=sites, placed_sha256=digest(linked),
                placed_equal_bytes=len(linked), target_sha256=digest(target))


def prior_caller(row):
    src = row["source"]
    prior = row["prior_candidate"]
    source = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"] + src["length"]]
    require(digest(source) == src["body_sha256"], "prior candidate digest")
    def rels(w):
        ref = w["relocations"]
        value = json.loads((ROOT / ref["path"]).read_bytes())
        for key in ref["pointer"]:
            value = value[key]
        return value
    original = {r["offset"]: r for r in rels(prior)}
    pending = rels(row)
    require([r["offset"] for r in pending] == [61, 264], "caller open fields")
    for r in pending:
        require(original[r["offset"]] == dict(r, symbol=original[r["offset"]]["symbol"]), "prior ELF field")
    return source, [original[r["offset"]] for r in pending]


def controls(start, source, target, rels, bindings):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]
    def reject(*args):
        try:
            place(start, *args)
        except ValueError:
            return
        raise RuntimeError("corruption accepted")
    fields = {r["offset"] + i for r in rels for i in range(4)}
    for i in range(len(source)):
        if i not in fields:
            reject(flip(source, i), target, rels, bindings)
    for j, r in enumerate(rels):
        # An operand-only change still satisfies a mask-only comparison.
        changed = flip(target, r["offset"])
        require(compare(source, changed, rels)["relocation_qualified"], "control setup")
        reject(source, changed, rels, bindings)
        wrong = bindings.copy()
        wrong[j] = (wrong[j][0], wrong[j][1] + 1)
        reject(source, target, rels, wrong)
    reject(source, target, rels[1:], bindings)
    reject(source[:-1], target, rels, bindings)
    reject(source, target, [dict(rels[0], addend=-3), *rels[1:]], bindings)
    return dict(nonfield_flips=len(source) - len(fields), masked_changes=len(rels),
                wrong_destinations=len(rels), dropped=1, truncated=1, wrong_addend=1)


def symbol_classes(record):
    """Only legacy Rust hash suffixes can vary across Cargo checkout paths."""
    classes = {}

    def label(match):
        index = classes.setdefault(match.group(0), len(classes))
        return f'{match[1]}#{index}E"'

    return re.sub(r'("symbol": "(?:[.]text[.])?_ZN[^"\\\n]+17h)[0-9a-f]{16}E"', label, record)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path, help="clean Cargo release/deps directory")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = P / "records.json"
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong node")
    sec = {s["name"]: s for s in sections(data)}
    text = sec[".text"]
    require(text["address"] == 0x1419300 and text["offset"] == 0x1418300
            and text["flags"] & 6 == 6, ".text mapping")
    for name in [".eh_frame", ".gcc_except_table"]:
        require(sec[name]["address"] == sec[name]["offset"], "unwind mapping")
    frames = {start: frame(data, start) for start in FDE}
    def body(start):
        end = frames[start]["end"]
        require(text["address"] <= start < end <= text["address"] + text["size"], "extent")
        return data[start-0x1000:end-0x1000]
    windows = registry()
    for start, row in windows.items():
        require(row["end"] == frames[start]["end"] and row["target_body_sha256"] == digest(body(start)),
                "registry extent or hash")
    if args.objects:
        probe = object_record(args.objects.glob("vault_pair_115-*.vault_pair_115.*.rcgu.o"))
    else:
        require(not args.write, "regeneration requires objects")
        probe = json.loads(path.read_text(encoding="utf-8"))["object"]
    raw = bytes.fromhex(probe["source_hex"])
    require(digest(raw) == probe["source_sha256"] and len(raw) == probe["length"], "object digest")
    rels = probe["relocations"]
    writer = unique_writer(data, text, raw, rels)
    slots = imports(data, sec)
    memcpy, = [k for k, v in slots.items() if v[1] == "memcpy"]
    plt = sec[".plt"]
    p = plt["offset"] + 0x63f0a50 - plt["address"]
    require(data[p:p+2] == b'\xff\x25' and 0x63f0a56 + struct.unpack_from("<i", data, p+2)[0]
            == 0x64ee178, "unwind PLT slot")
    header = ("write_array_len", 0x3d50270)
    free = ("sdallocx", 0x64df4a0)
    bindings = [header, ("serialize_element", 0x41d3a50), header, ("write_uint", 0x3d517e0),
                free, ("CreateVault", 0x46c9450), ("SerializeTuple$GT$3end", 0x41d3f60),
                free, free, ("_Unwind_Resume", 0x63f0a50)]
    result = place(writer, raw, body(writer), rels, bindings)
    lsda = frames[writer]["lsda"]
    exc = bytes.fromhex(probe["exception_section"])
    require(exc[:4] == bytes.fromhex("ffff011b") and len(exc) == 32
            and data[lsda:lsda+32] == exc, "LSDA or trailing byte")
    source, pending = prior_caller(windows[CALLER])
    destinations = [("rmp_serde::encode::write_named", writer), ("memcpy", memcpy)]
    parent = place(CALLER, source, body(CALLER), pending, destinations)
    parent.update(source_sha256=digest(source), relocations=pending)
    asm, xrefs = [], []
    for start in (ENTRY, CALLER, writer):
        ins = disasm(body(start), start)
        asm.extend(f"{i.address:x}  {i.bytes.hex():30} {i.mnemonic} {i.op_str}".rstrip() for i in ins)
        calls = [i for i in ins if i.mnemonic == "call"]
        if start == writer:
            require([i.address for i in calls] == [r["site"] for r in result["placements"]], "call coverage")
        for i in calls:
            if i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm in (CALLER, writer):
                xrefs.append([start, i.address, i.operands[0].imm])
    require(xrefs == [[ENTRY, 0x46dbaf6, CALLER], [CALLER, 0x38d2f2c, writer]], "caller xrefs")
    tests = {"writer": controls(writer, raw, body(writer), rels, bindings),
             "caller": controls(CALLER, source, body(CALLER), pending, destinations)}
    doc = dict(target_sha256=SHA, coordinate_system="ELF VA, exclusive ends", object=probe,
               writer=result, prior_caller=parent, focused_fdes=list(frames.values()),
               registry={hex(k): v["id"] for k, v in windows.items()}, dynamic_slots=slots,
               bounded_xrefs=xrefs, unique_text_matches=[writer], controls_rejected=tests)
    for out, content in [(path, json.dumps(doc, indent=2) + "\n"),
                         (P / "target.asm", "\n".join(asm) + "\n")]:
        if args.write:
            out.write_text(content, encoding="utf-8")
        elif args.objects and out == path:
            require(symbol_classes(out.read_text(encoding="utf-8")) == symbol_classes(content), "records.json drift")
        else:
            require(out.read_text(encoding="utf-8") == content, out.name + " drift")
    print("Unique writer in .text, two caller xrefs, LSDA + alignment byte match, dynamic slots verified")
    for addr, rec in [(writer, result), (CALLER, parent)]:
        m = rec["comparison"]
        print(f"{addr:#x} raw {m['raw_equal_bytes']}/{m['bytes']}, "
              f"outside relocations {m['equal_non_relocation_bytes']}/{m['non_relocation_bytes']}, "
              f"placed {rec['placed_equal_bytes']}/{m['bytes']}")
    print("Rejected", tests)


if __name__ == "__main__":
    main()
