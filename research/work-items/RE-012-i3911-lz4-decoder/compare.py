"""Compare complete #115 transport decompress_lz4 FDEs and inspect their direct dependencies."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DEC, SIZE = 0x477f8c0, 2658


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


cd = module("lock_drop", "RE-012-i3911-lock-drop/compare_drop.py")
elf, sha, require = cd.elf, cd.sha, cd.require
ROLES = {
    0x6355900: "_rjem_calloc", 0x635de30: "_rjem_sdallocx",
    0x477e5c0: "Sink$GT$22extend_from_slice_wild",
    0x4775f10: "anyhow..Error$GT$4from", 0x477e770: "anyhow9__private10format_err",
    0x4775b40: "anyhow..Error$GT$3msg", 0x141e3a0: "format_inner",
    0x4753c10: "DecompressError$u20$as$u20$core..fmt..Display",
    0x4769f70: "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Display",
    0x4769ef0: "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Debug",
    0x16817e0: "slice_index_fail", 0x1680e80: "panic_fmt",
    0x1680cbf: "panic_bounds_check", 0x1681da0: "panic_const_add_overflow",
    0x1681e40: "panic_const_sub_overflow", 0x141e264: "raw_vec12handle_error",
}
DATA = {
    0x7e1c3a: b"dest is out of bounds", 0x7e1aea: b"lz4 bytes over limit",
    0x4405c3: b"\xc0\x10 @@ [buf.len(): \xc0\x18] @ [uncompressed_size: \xc0\x0e] @ [max_len: \xc0\x01]\0",
}


def location(image, slot):
    path = image.slots[slot]
    length, line, col = struct.unpack("<QII", image.read(slot+8, 16))
    require(0 < length < 256, "source path length")
    text = image.read(path, length)
    for suffix in (b"/src/block/decompress_safe.rs", b"/src/sink.rs", b"/slice/index.rs"):
        if text.endswith(suffix):
            require(b"lz4_flex" in text or b"library/core/src/slice" in text, "location origin")
            return (suffix.decode(), line, col)
    raise ValueError("unrecognized location")


def resume(image, addr):
    op = image.read(addr, 6)
    require(op[:2] == b"\xff\x25" and
            image.slots[addr + 6 + struct.unpack_from("<i", op, 2)[0]] == "_Unwind_Resume", "PLT")


def allocator(native, link, dest, va, code, rel, symbol, info):
    from io import BytesIO
    # Resolve the ELF relocations against the independently placed RE-002
    # sections. Never derive a placement from the captured callee's operands.
    path = HERE.parent / "RE-002-node115-jemalloc-source-link/linked-comparison.json"
    blob = path.read_bytes()
    require(sha(blob) == "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0", "placements")
    doc = json.loads(blob)
    row, = (r for r in doc["records"] if r["start"] == dest)
    placement, = row["builds"]
    require(doc["target_sha256"] == elf.SHA256 and placement["symbol"] == symbol
            and row["end"] == dest+len(code) and row["sha256"] == info["target_sha256"], "callee record")
    nf, bf = native.frame(dest), link.frame(va)
    require(nf["range"] == bf["range"] == len(code) and nf["cfi"] == bf["cfi"]
            and not nf["lsda"] and not bf["lsda"], "allocator FDE")
    tls, = (s for s in ELFFile(BytesIO(link.blob)).iter_segments() if s["p_type"] == "PT_TLS")
    align = tls["p_align"]
    tp = (tls["p_memsz"] + align - 1) & -align
    refs = {at-va: link.syms[key >> 32] for at, key, _ in struct.iter_unpack("<QQq", link.section(".rela.text"))
            if va <= at < va+len(code)}
    placed = bytearray(code)
    touched = set()
    checked = []
    for field, (off, k, label, target, add) in zip(rel, placement["fields"], strict=True):
        require((field["offset"], field["kind"]) == (off, k) and k in (2, 4, 22, 42), "field shape")
        require(0 <= off <= len(code)-4 and not touched.intersection(range(off, off+4)), "field overlap")
        touched.update(range(off, off+4))
        name, kind, section, start, length = refs[off]
        actual, = struct.unpack_from("<i", code, off)
        if label.startswith(".text."):
            require(k == 2 and kind == 3 and name == "" and add == -4, "section label")
            addr = start + field["addend"] - add
            require(link.names[addr] == label[6:], "local function")
        else:
            require(name == label and field["addend"] == add, "symbol and addend")
            addr = start
        if k == 22:
            require(kind == 6 and length == 2632 and actual == addr - tp
                    and target == -4264 and add == -4, "TLS")
            value = target
        else:
            if not section:
                require(k == 4 and not addr, "external")
                addr = actual + va + off - add
                stub = link.read(addr, 6)
                require(stub[:2] == b"\xff\x25" and
                        link.slots[addr+6+struct.unpack_from("<i", stub, 2)[0]] == name, "PLT import")
            require(actual == addr + add - va - off, "linked field")
            value = target + add - dest - off
        struct.pack_into("<i", placed, off, value)
        checked.append([off, k, label, addr, target, add])
    target_code = native.read(dest, len(code))
    require(placed == target_code, "placed allocator")
    for off, *_ in checked:
        bad = bytearray(placed)
        bad[off] ^= 1
        require(bad != target_code, "field mutation")
    fixed = len(code) - len(touched)
    info.update(fields=len(rel), fixed=[fixed, fixed], placed=sha(placed), placements=checked,
                raw=sum(a == b for a, b in zip(code, target_code)))
    return info


def helper(native, link, dest, addr, symbol):
    _, va, code, rel = link.function(symbol)
    require(addr == va, "helper symbol")
    size = native.frame(dest)["range"]
    info = dict(node=size, link=len(code), source_sha256=sha(code), target_sha256=sha(native.read(dest, size)))
    if dest == 0x6355900 and len(code) in (7890, 7906):
        offsets = ((0x846, 11), (0x86f, 9), (0x880, 15))
        info["lookup"] = [code[o:o+n].hex() for o, n in offsets]
        require((info["lookup"] == [native.read(dest+o, n).hex() for o, n in offsets])
                == (len(code) == 7906), "address-width control")
    if size == len(code):
        if dest in (0x6355900, 0x635de30):
            return allocator(native, link, dest, addr, code, rel, symbol, info)
        info["fields"] = len(rel)
        score = elf.bp.compare(code, native.read(dest, size), rel)
        info["fixed"] = [score["equal_non_relocation_bytes"], score["non_relocation_bytes"]]
    return info


def units(d):
    out = {}
    for path in d.glob("*.o"):
        unit = int(path.name.split("-cgu.")[1].split(".")[0])
        with path.open("rb") as stream:
            for sym in ELFFile(stream).get_section_by_name(".symtab").iter_symbols():
                if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                for tag in ("14decompress_lz4", "11copy_within", "22extend_from_slice_wild", "17compress_internal"):
                    if tag in sym.name:
                        out.setdefault(tag, []).append([unit, sym["st_size"]])
    return {tag: sorted(v) for tag, v in sorted(out.items())}


def fields(code, base):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(code, base))
    require(len(ins) == 603 and sum(i.size for i in ins) == SIZE, "instruction partition")
    out = {}
    for i in ins:
        if "rip" in i.op_str:
            require(i.disp_size == 4, "displacement width")
            out[i.address-base+i.disp_offset] = 2 if i.mnemonic == "lea" else 9
        elif i.mnemonic == "call":
            require(i.imm_size == 4, "direct call")
            out[i.address-base+i.imm_offset] = 4
    return out


def compare(native, directory, variant):
    pair = cd.Image(directory / "pair/decoder")
    _, pv, bad, _ = pair.function("14decompress_lz4")
    require(len(bad) == pair.frame(pv)["range"] == 2618, "negative control")
    group = {v: units(directory / v) for v in ("pair", "triple", "quad")}
    for case, decoder_unit, copy_unit in (("pair", 1, 0), ("triple", 0, 1), ("quad", 1, 2)):
        u = group[case]
        sink_unit = int(case == "quad")
        require(u["14decompress_lz4"] == [[decoder_unit, 2618 if case == "pair" else SIZE]]
                and u["11copy_within"] == [[copy_unit, 114]]
                and u["22extend_from_slice_wild"] == [[sink_unit, 276]]
                and [x[0] for x in u["17compress_internal"]] == [sink_unit]*2, "unit layout")
    link = cd.Image(directory / variant / "decoder")
    name, va, code, rel = link.function("14decompress_lz4")
    target = native.read(DEC, SIZE)
    nf, bf = native.frame(DEC), link.frame(va)
    require(nf["range"] == bf["range"] == len(code) == SIZE, "extent")
    require(nf["cfi"] == bf["cfi"] and nf["sites"] == bf["sites"]
            and len(nf["sites"]["call_sites"]) == 11, "CFI and LSDA")
    score = elf.bp.compare(code, target, rel)
    require(score["relocation_qualified"] and len(rel) == 46, "fixed bytes")
    require(fields(target, DEC) == fields(code, va) == {r["offset"]: r["kind"] for r in rel}, "operand map")
    edges, known, helpers = [], {}, {}
    indices = {at-va: info >> 32 for at, info, _ in struct.iter_unpack("<QQq", link.section(".rela.text"))
               if va <= at < va+SIZE}
    for r in rel:
        slot, dest = native.edge(DEC, r)
        place, compiled = link.edge(va, r)
        label, _, _, value, _ = link.syms[indices[r["offset"]]]
        if r["kind"] == 9:
            require(r["addend"] == -4 and (value or label) == compiled, "GOT symbol")
        elif label == "_Unwind_Resume":
            require(r["addend"] == -4 and dest == 0x63f0a50, "resume relocation")
        else:
            require(value + r["addend"] + 4 == place, "linked symbol + addend")
        symbol = link.names.get(compiled, "")
        if dest in ROLES:
            require(ROLES[dest] in symbol, (hex(dest), symbol))
            if dest not in known:
                helpers[hex(dest)] = helper(native, link, dest, compiled, symbol)
        elif dest in ("memmove", "memset"):
            require(dest == compiled, "import")
            symbol = dest
        elif dest == 0x63f0a50:
            resume(native, dest)
            resume(link, compiled)
            symbol = "_Unwind_Resume"
        elif dest in DATA:
            value = DATA[dest]
            require(native.read(dest, len(value)) == link.read(compiled, len(value)) == value, "constant")
            symbol = value.hex()
        else:
            loc = location(native, dest)
            require(r["kind"] == 2 and loc == location(link, compiled), "source location")
            symbol = "%s:%d:%d" % loc
        require(known.setdefault(dest, compiled) == compiled, "repeated referent")
        edges.append(dict(**r, target_operand=slot, target=dest, source_operand=place,
                          source=compiled, role=symbol))
    require(len(known) == len(set(known.values())) and ROLES.keys() <= known.keys()
            and DATA.keys() <= known.keys(), "referent bijection")
    rec = dict(start=DEC, end=DEC+SIZE, function="decompress_lz4", component="transport",
               symbol=name, source_va=va, source_offset=0, source_size=SIZE,
               target_body_sha256=sha(target), source_body_sha256=sha(code),
               relocations=rel, bindings=edges, target_fde=nf, source_fde=bf, comparison=score)
    return code, dict(target_sha256=elf.SHA256, records=[rec], units=group, helpers=helpers,
                      control_sha256=sha(bad), control_bytes=len(bad))


def controls(native, code, rec):
    target = native.read(DEC, SIZE)
    # Re-encode each expected edge independently of the mutated candidate.
    expected = bytearray(code)
    for r in rec["bindings"]:
        off = r["offset"]
        struct.pack_into("<i", expected, off, r["target_operand"] - DEC - off - 4)

    def accepts(candidate):
        return len(candidate) == SIZE and candidate == expected

    require(accepts(target), "original")
    for i in range(SIZE):
        require(not accepts(target[:i]+bytes([target[i]^1])+target[i+1:]), i)
    for bad in (target[1:], target+b"\0", target[1:]+target[:1]):
        require(not accepts(bad), "boundary")


def register(doc):
    reg = module("forwarders", "RE-012-node115-channel-forwarder-workers/rebuild.py")
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = "transport-lz4"
    reg.LINK.FUNCTIONS = {"decompress_lz4": (DEC, "net_utils bounded LZ4 decoder")}
    reg.SHARD = ROOT / "research/byte-windows/fp-transport.json"
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(doc)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2) + "\n", encoding="utf-8")


def measure(native, directory):
    code, doc = compare(native, directory, "vaddr48")
    require(len(doc["helpers"]) == 16 and all(h["fixed"][0] == h["fixed"][1]
            for h in doc["helpers"].values()), "direct helper coverage")
    sizes = {"triple": (3751, 152), "quad": (3751, 152), "vaddr57": (7890, 165)}
    for case, expected in sizes.items():
        other, control = compare(native, directory, case)
        alt, = control["records"]
        controls(native, other, alt)
        require(tuple(control["helpers"][a]["link"] for a in ("0x6355900", "0x635de30"))
                == expected, "allocator control")
        doc[case] = dict(source_sha256=sha(other), raw=alt["comparison"]["raw_equal_bytes"],
                         helpers=control["helpers"])
    return code, doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    native = cd.Image(elf.NODE, True)
    require(native.read(0x5ab57d5, 6).hex() == "ff15b51fa300"
            and native.slots[0x64e7790] == DEC, "RPC caller")
    paths = [args.root / side for side in ("first", "second")]
    for variant in ("pair", "triple", "quad", "vaddr57", "vaddr48"):
        require(not (paths[0]/variant/"decoder").samefile(paths[1]/variant/"decoder"), "distinct builds")
    code, doc = measure(native, paths[0])
    require((code, doc) == measure(native, paths[1]), "two builds")
    rec, = doc["records"]
    controls(native, code, rec)
    for name, data in (("rebuilt.bin", code), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    if args.register:
        register(doc)
    print(HERE.name, elf.SHA256, "two builds agree")
    print("0x5ab57d5 via 0x64e7790 ->", hex(DEC), "pair", doc["control_bytes"], "triple and quad", SIZE)
    print("units", doc["units"])
    for case in ("triple", "quad", "vaddr57"):
        print(case, doc[case]["source_sha256"], "raw", doc[case]["raw"])
    for name, data in (("vaddr57", doc["vaddr57"]), ("vaddr48", doc)):
        print(name, "calloc +846 +86f +880", *data["helpers"]["0x6355900"]["lookup"])
        for addr in ("0x6355900", "0x635de30"):
            h = data["helpers"][addr]
            print(addr, "link", h["link"], "raw", h.get("raw"), "placed", h.get("placed"),
                  "fields tested", len(h.get("placements", [])))
    print("source", hex(rec["source_va"]), sha(code), "node", rec["target_body_sha256"])
    score = rec["comparison"]
    print("raw", score["raw_equal_bytes"], "fixed", score["equal_non_relocation_bytes"], "/",
          score["non_relocation_bytes"], "fields", len(rec["bindings"]), "destinations",
          len({r["target"] for r in rec["bindings"]}))
    print("603 instructions, CFI and 11 LSDA rows agree")
    print("2658 byte mutations and short, long, rotated bodies rejected")
    for a, row in doc["helpers"].items():
        print("helper", a, "node/link", row["node"], row["link"], "fixed", row.get("fixed"), "triple size", doc["triple"]["helpers"][a]["link"])


if __name__ == "__main__":
    main()
