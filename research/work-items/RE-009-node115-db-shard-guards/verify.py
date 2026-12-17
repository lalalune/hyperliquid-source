"""RE-009. Compare complete Rust FUNCs, following actual ThinLTO operands on #115."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require
from census import object_functions
from elf_index import sections

MARKER, EVM, CORE = 0x1696b90, 0x44699c0, 0x5a007c0
SEARCH = (0x43cd5b0, 0x59dbff0)
DEBUG = (0x44e5d80, 0x5aa7780)
NAMES = (b"Exchange", b"Rpc", b"EvmState")
GOT = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df498: (0x141e264, "handle_error"),
    0x64df680: (0x16829d0, "to_upper"),
    0x64df720: (0x167fa70, "Formatter3pad"),
    0x64df678: (0x141d8f0, "to_uppercase"),
    0x64df6e8: (0x141e3a0, "format_inner"),
    0x64df6f0: (0x1680500, "4core3fmt5write"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df6a0: (0x1680c30, "unwrap_failed"),
    0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64df9f0: (0x5c87d50, "Once4call"),
    0x64e0918: (0x64f06c0, "STATIC_CONFIG"),
    0x64dfcb8: (0x167ff90, "StrSearcher3new"),
    0x64df670: (0x16806c0, "slice_error_fail"),
    0x64df620: (0x1680cbf, "panic_bounds_check"),
}
DIRECT = {
    **dict.fromkeys((0x1695f80, 0x43bd910, 0x5963a10, 0x141c980), "do_reserve_and_handle"),
    0x1692890: "Display", 0x1696d50: "Display", 0x15ebba0: "Display", 0x155c6e0: "Display",
    **dict.fromkeys(SEARCH, "is_contained_in"), **dict.fromkeys(DEBUG, "RocksDbShard"),
    0x44e58d0: "simd_contains", 0x5a5d260: "simd_contains",
}
LITERALS = {
    **dict.fromkeys((0x47b3ec, 0x7d0537, 0x93a108), b"Error"),
    0x43b857: b"\xc0\0", 0x443e39: b"\xc0\x18/hyperliquid_data/db_hub\0",
    0x442eac: b"\xc0\x15/CHECKPOINT_COMPLETE_\xc0\0",
    0x44dbf5: b"$db_home contains db_bundle in path: \xc0\0",
    0x4595c0: NAMES[0], 0x47b428: NAMES[1], 0x459a58: NAMES[2],
    **dict.fromkeys((0x47b3f1, 0x7d31d2, 0x93a961),
                    b"a Display implementation returned an error unexpectedly"),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def at(image, addr, size):
    off = image.offset(addr)
    return image.blob[off:off+size]


def signed(data, off=0):
    return struct.unpack_from("<i", data, off)[0]


def relative(image, addr, opcode):
    ins = at(image, addr, len(opcode) + 4)
    require(ins.startswith(opcode), f"opcode at {addr:#x}")
    return addr + len(ins) + signed(ins, len(opcode))


class Object:
    def __init__(self, data):
        secs = sections(data)
        self.data = {s["name"]: data[s["offset"]:s["offset"]+s["size"]] for s in secs}
        strings = self.data[".strtab"]
        self.labels = []
        self.functions = {}
        funcs = {name: (body, rels) for names, body, rels in object_functions(data) for name in names}
        for pos, info, _, idx, value, _ in struct.iter_unpack("<IBBHQQ", self.data[".symtab"]):
            label = strings[pos:strings.index(0, pos)].decode()
            sec = secs[idx]["name"] if 0 < idx < len(secs) else ""
            self.labels.append((label or sec, sec, value))
            if label in funcs and (info & 15) == 2:
                self.functions[sec] = (label, *funcs[label])

    def edges(self, section):
        for off, info, add in struct.iter_unpack("<QQq", self.data.get(".rela" + section, b"")):
            yield off, info & 0xffffffff, add, self.labels[info >> 32]


def import_name(image, slot, plt=False):
    table = image.named[".rela.plt" if plt else ".rela.dyn"]
    for addr, info, _ in struct.iter_unpack("<QQq", at(image, table["address"], table["size"])):
        if addr == slot and info & 0xffffffff == (7 if plt else 6):
            entry = image.named[".dynsym"]["address"] + (info >> 32)*24
            pos, = struct.unpack("<I", at(image, entry, 4))
            start = image.offset(image.named[".dynstr"]["address"] + pos)
            return image.blob[start:image.blob.index(0, start)].decode()
    raise ValueError(f"missing import at {slot:#x}")


def static_checks(image):
    rel = image.relative()
    require(import_name(image, 0x64df9f8) == "bcmp", "bcmp import")
    require(import_name(image, 0x64df508) == "memcpy", "memcpy import")
    require(import_name(image, relative(image, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "unwind PLT")
    for call, entry, block, value in [(0x452470c, EVM, 0x45247f2, 0x4000),
                                       (0x57c65df, CORE, 0x57c66c6, 0x8000)]:
        require(relative(image, call, b"\xe8") == entry, "open guard")
        require(at(image, block, 5) == b"\xbe" + struct.pack("<I", value), "block size")
        require(rel[relative(image, block+5, b"\xff\x15")] == 0x5d34c40, "block setter")
    for call in (0x44692f6, 0x25d4416, 0x59fff26, 0x1693024):
        require(at(image, call-5, 5) == b"\xbe\x02\0\0\0", "EVM selector")
        require(relative(image, call, b"\xe8") == MARKER, "marker formatter")
        require(rel[relative(image, call+18, b"\xff\x15")] == 0x1500d20, "regular file")
    require(relative(image, 0x1692e77, b"\xe8") == MARKER, "checkpoint writer")
    require(image.exact_fde(0x1692ff0)[1] == 0x1693220 and
            at(image, 0x169303c, 2) == b"\x89\xc5" and
            at(image, 0x1693053, 3) == b"\x40\x84\xed" and
            relative(image, 0x1693056, b"\x0f\x85") == 0x1693168 and
            at(image, 0x1693149, 5) == b"\xb9\x02\0\0\0" and
            relative(image, 0x169314e, b"\xe8") == 0x1692ca0 and
            at(image, 0x1693168, 4) == b"\x40\x80\xf5\x01" and
            at(image, 0x169317c, 4) == b"\x40\x88\x6b\x18", "typed retry skips copy")
    require(rel[0x64f06c0] == 0x17785f0 and rel[relative(image, 0x1778621, b"\xff\x15")] == 0x17780c0,
            "configuration initializer")
    require(at(image, 0x1778618, 9) == bytes.fromhex("4989e74c89ff4889de") and
            at(image, 0x17786b0, 9) == bytes.fromhex("0f100424410f114618"), "cham_dir field")
    require(at(image, 0x5a00802, 4) == bytes.fromhex("4883c318"), "default root offset")
    for slot, (dest, _) in GOT.items():
        require(rel[slot] == dest, f"GOT {slot:#x}")
    for addr, literal in LITERALS.items():
        require(at(image, addr, len(literal)) == literal, f"literal {addr:#x}")
    for i, name in enumerate(NAMES):
        require(at(image, rel[0x6408c50+8*i], len(name)) == name, "marker table order")
    require(at(image, 0x47b450, 24) == struct.pack("<3Q", *map(len, NAMES)), "marker lengths")


KIND_DEBUG = (0x3d5ca00, 0x57e9350)
ROUTERS = (0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110)


def kind_table(image, formatter):
    sizes = relative(image, formatter+3, b"\x48\x8d\x0d")
    pointers = relative(image, formatter+14, b"\x48\x8d\x0d")
    result = []
    for i in range(29):
        size, = struct.unpack("<Q", at(image, sizes+8*i, 8))
        require(0 < size < 32, "kind name length")
        dest = pointers + signed(at(image, pointers+4*i, 4))
        result.append(at(image, dest, size))
    return result


def routes(image):
    # r14 points at StaticConfig. Follow the byte arithmetic, unsigned compares
    # and the two paths into the formatting block at router + 0x206.
    gate = bytes.fromhex(
        "410fb64e4880c1f680f9177328b801fe4100d3e84080c5e84080fdfd0f92c108"
        "c1f6c101741949bc0000000000000080e9a30000004080c5e84080fdfd72e7")
    result = []
    for i, base in enumerate(ROUTERS):
        _, end = image.exact_fde(base)
        require(end-base == 1056 and at(image, base+0x1c7, len(gate)) == gate, "writer condition")
        require(at(image, base+0x25, 11) == bytes.fromhex("b8fffe1f03440fa3f87335")
                and at(image, base+0x65, 18) == bytes.fromhex("b80001e000440fa3f80f838702000041b501")
                and at(image, base+0x30b, 3) == bytes.fromhex("41b502"), "shard masks")
        mask0, = struct.unpack("<I", at(image, base+0x26, 4))
        mask1, = struct.unpack("<I", at(image, base+0x66, 4))
        prefixes = relative(image, base+0xd9, b"\x48\x8d\x05")
        fmt = relative(image, base+0x213, b"\x48\x8d\x05")
        require(fmt == KIND_DEBUG[i//3] and prefixes == (0x6479df0, 0x64b1038)[i//3], "table owner")
        cfg = relative(image, base+0x1b4, b"\x4c\x8b\x35")
        require(image.relative()[cfg] == 0x64f06c0, "writer configuration")
        template = relative(image, base+0x222, b"\x48\x8d\x35")
        require(at(image, template, 7) == b"\x04dhs/\xc0\0", "writer name")
        calls = [image.relative()[relative(image, base+off, b"\xff\x15")]
                 for off in (0x236, 0x253, 0x266)]
        require(calls == [0x141e3a0, 0x1546700, 0x1546000], "format, daily, hourly")
        rows = []
        for k, name in enumerate(kind_table(image, fmt)):
            prefix = at(image, image.relative()[prefixes+8*k], 2)
            shard = 0 if mask0 & (1 << k) else 1 if mask1 & (1 << k) else 2
            bits = []
            for byte in range(256):
                index = (byte + gate[7]) & 255
                skip = ((k + gate[23]) & 255) < gate[27]
                if index < gate[10]:
                    skip |= (signed(gate, 14) >> index) & 1
                bits.append("0" if skip else "1")
            rows.append(f"{k}\t{name.decode()}\t{prefix.decode()}\t{shard}\t{''.join(bits)}\n")
        if result:
            require(rows == result, "router disagreement")
        result = rows
    return "".join(result)


def verify(deps, image):
    static_checks(image)
    objects = []
    exports = {}
    for path in sorted(deps.glob("storage_guards-*.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        objects.append(obj)
        for label, sec, value in obj.labels:
            if sec and label != sec:
                exports[label] = obj, sec, value

    def resolve(obj, ref):
        label, sec, value = ref
        return (obj, sec, value) if sec else exports[label]

    queue = {}
    for va, needle in [(MARKER, "17checkpoint_marker17h"), (EVM, "check_db_home_evm"),
                       (CORE, "check_db_home_core")]:
        pair, = [(obj, sec) for obj in objects for sec, (name, _, _) in obj.functions.items()
                 if needle in name]
        queue[va] = pair

    kind_pair, = [(obj, sec) for obj in objects for sec, (name, _, _) in obj.functions.items()
                  if "DbKind" in name and ".llvm." in name and "Debug" in name and "3fmt" in name]
    queue.update(dict.fromkeys(KIND_DEBUG, kind_pair))

    def bind(dest, obj, sec):
        name, body, _ = obj.functions[sec]
        if dest in queue:
            old, key = queue[dest]
            require(old.functions[key][1] == body, "conflicting callee")
        else:
            queue[dest] = obj, sec
        return name

    def data_binding(va, dest, obj, sec, start):
        data = obj.data[sec][start:]
        if dest in (0x451530, 0x4522d0, 0x456a60):
            require(data[:16] == at(image, dest, 16), "uppercase SIMD")
            return dict(simd_hex=data[:16].hex())
        if dest in LITERALS:
            literal = LITERALS[dest]
            require(data.startswith(literal), "source literal")
            return dict(literal_hex=literal.hex())
        names = kind_table(image, va) if va in KIND_DEBUG else NAMES
        if dest == 0x47b450 or (va in DEBUG + KIND_DEBUG and len(data) == len(names)*8):
            require(data == at(image, dest, len(data)) == struct.pack(f"<{len(names)}Q", *map(len, names)),
                    "lengths")
            return dict(lengths=list(map(len, names)))
        edges = list(obj.edges(sec))
        require(not start, "subobject")
        if dest == 0x6408c50 or va in DEBUG + KIND_DEBUG:
            absolute = dest == 0x6408c50
            width = 8 if absolute else 4
            require(len(edges) == len(names) and len(data) == len(names)*width, "table size")
            pointers = []
            for i, (off, kind, add, ref) in enumerate(edges):
                require((off, kind, add) == (width*i, 1 if absolute else 2, 0 if absolute else off),
                        "shard table relocation")
                target = image.relative()[dest+off] if absolute else dest+signed(at(image, dest+off, 4))
                owner, key, pos = resolve(obj, ref)
                name = names[i]
                require(owner.data[key][pos:pos+len(name)] == at(image, target, len(name)) == name,
                        "shard spelling")
                pointers.append(hex(target))
            return dict(shard_pointers=pointers)
        if len(data) == 24 and len(edges) == 1:
            (off, kind, add, ref), = edges
            require((off, kind) == (0, 1), "location pointer")
            owner, key, pos = resolve(obj, ref)
            size, line, col = struct.unpack_from("<QII", data, 8)
            filename = owner.data[key][pos+add:pos+add+size].decode().split("/library/")[-1]
            target = image.location(dest, image.relative())
            if target[0].startswith("library/"):
                require((filename, line, col) == (target[0].removeprefix("library/"), *target[1:]), f"sysroot location {(filename,line,col)} vs {target}")
            elif va in (CORE, EVM):
                require(target == ("db/src/db_home.rs", 85, 13), f"guard location {filename} {target}")
            return dict(source_location=[filename, line, col], target_location=list(target))
        require(len(data) in (32, 40, 48), f"vtable {dest:#x}")
        require(data[8:24] == at(image, dest+8, 16), "size and alignment")
        slots = {}
        for off, kind, add, ref in edges:
            require(kind == 1 and not add, "vtable method relocation")
            address = image.relative()[dest+off]
            owner, key, pos = resolve(obj, ref)
            require(not pos, "vtable method offset")
            if dest != 0x6408970:
                bind(address, owner, key)
            slots[off] = hex(address)
        require(set(slots) == {i for i in range(0, len(data), 8) if dest+i in image.relative()},
                "vtable entries")
        return dict(vtable=slots)

    records, rebuilt = [], bytearray()
    seen = set()
    while len(seen) < len(queue):
        va = next(k for k in queue if k not in seen)
        seen.add(va)
        obj, sec = queue[va]
        name, source, rels = obj.functions[sec]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        metrics = compare(source, target, masks) if len(source) == len(target) else None
        if "do_reserve_and_handle" not in name:
            require(metrics and metrics["relocation_qualified"], f"code at {va:#x}")
        bindings = []
        for off, kind, add, ref in (obj.edges(sec) if metrics else []):
            require(add == -4 and kind in (2, 4, 9), "unrecognized code relocation")
            dest = va + off + 4 + signed(target, off)
            label = ref[0]
            edge = dict(offset=off, destination=hex(dest), symbol=label)
            bindings.append(edge)
            if "do_reserve_and_handle" in name:
                # Leaf comparison boundary. Retain the next edges without recursing.
                continue
            if kind == 9:
                if dest in (0x64df9f8, 0x64df508):
                    require(label == import_name(image, dest), "import name")
                else:
                    callee, fragment = GOT[dest]
                    require(fragment in label, f"GOT symbol {label}")
                    edge["resolved"] = hex(callee)
                    if callee == 0x141d8f0:
                        owner, key, _ = resolve(obj, ref)
                        bind(callee, owner, key)
            elif dest == 0x63f0a50:
                require(label == "_Unwind_Resume", "unwind symbol")
            else:
                owner, key, pos = resolve(obj, ref)
                if key.startswith(".text"):
                    require(not pos and DIRECT[dest] in bind(dest, owner, key), "direct call")
                else:
                    edge.update(data_binding(va, dest, owner, key, pos))
        records.append(dict(start=va, end=end, symbol=name, target_hex=target.hex(),
                            source_size=len(source), source_offset=len(rebuilt), source_body_sha256=sha(source),
                            target_body_sha256=sha(target), relocations=masks, bindings=bindings,
                            comparison=metrics))
        rebuilt.extend(source)
    require(set(DIRECT) <= seen, "missing helper")
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    prior = {0x141c980, 0x1695f80, 0x1696aa0, 0x43cd070, 0x44699c0, 0x44e58d0, 0x4eff4e0, 0x59dbf00, 0x5a007c0, 0x5a5d260}
    windows = [dict(start=r["start"], end=r["end"]) for r in records
               if r["comparison"] and r["comparison"]["relocation_qualified"] and r["start"] not in prior]
    return dict(target_sha256=SHA256, records=records, windows=windows), rebuilt.hex() + "\n"


def controls(image, records, bodies):
    # Exercise the checks below the outer file-hash gate. The input stays immutable.
    from copy import copy

    for addr in (0x57c66c8, 0x452470d, 0x44692f2, 0x1693025, 0x44dbf6, 0x459a58, 0x47b450,
                 ROUTERS[3]+0x1c7+14, 0x1693057, 0x169314f, 0x169316b):
        mutant = copy(image)
        offset = image.offset(addr)
        mutant.blob = bytearray(image.blob)
        mutant.blob[offset] ^= 1
        try:
            static_checks(mutant)
            routes(mutant)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted altered instruction/data {addr:#x}")
    mutant = copy(image)
    mutant.relative_map = dict(image.relative())
    mutant.relative_map[0x64df678] += 1
    try:
        static_checks(mutant)
    except ValueError:
        pass
    else:
        raise ValueError("accepted shifted uppercase function")
    raw = bytes.fromhex(bodies)
    for row in records["records"]:
        if not row["comparison"]:
            continue
        start = row["source_offset"]
        source = bytearray(raw[start:start+row["source_size"]])
        source[0] ^= 1
        stats = compare(source, bytes.fromhex(row["target_hex"]), row["relocations"])
        require(not stats["relocation_qualified"], "accepted corrupt entry")
    print("Rejected 11 instruction/data changes, a shifted GOT binding and every aligned entry mutation")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    records, bodies = verify(args.deps, image)
    controls(image, records, bodies)
    expected = routes(image)
    require((args.deps.parent.parent / "routes.tsv").read_text() == expected, "Rust route rows")
    print("6 routers agree with 29 Rust names, prefixes, shards and 7424 writer choices")
    for name, content in [("records.json", json.dumps(records, indent=2) + "\n"), ("rebuilt.hex", bodies), ("routes.tsv", expected)]:
        if args.write:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, name)
    rows = [r for r in records["records"] if r["comparison"] and r["comparison"]["relocation_qualified"]]
    gaps = [(hex(r["start"]), r["source_size"], r["end"] - r["start"])
            for r in records["records"] if r not in rows]
    print("Unmatched (VA, source, target)", gaps)
    print(SHA256, len(rows), "qualified FDEs", sum(r["comparison"]["raw_equal"] for r in rows),
          "raw equal", sum(r["comparison"]["raw_equal_bytes"] for r in rows), "/", sum(r["source_size"] for r in rows),
          "unmatched", len(records["records"])-len(rows))


if __name__ == "__main__":
    main()
