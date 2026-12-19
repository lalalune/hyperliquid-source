"""RE-009. Link the three-property EVM snapshot path to Rust and RocksDB."""
import argparse
from copy import copy
import json
from pathlib import Path
import struct
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed

PROPS = [(0x169306a, 0x47b310, b"rocksdb.cur-size-all-mem-tables"),
         (0x169307f, 0x47b32f, b"rocksdb.block-cache-usage"),
         (0x1693097, 0x47b348, b"rocksdb.size-all-mem-tables")]
CALLS = {
    0x1693117: 0x16941e0, 0x1693124: 0x16957a0, 0x169314e: 0x1692ca0,
    0x16941f3: 0x169b4a0, 0x1694298: 0x1691e20, 0x16942c4: 0x169b010,
    0x1694303: 0x1693570, 0x1694337: 0x16945a0, 0x1694372: 0x16945a0,
    0x169b53b: 0x16991e0, 0x16993b7: 0x1694390, 0x16943a6: 0x169b590,
    0x169b68a: 0x16971b0, 0x1692e02: 0x1698c00, 0x1698c15: 0x1697060,
    0x1698c5e: 0x1561530, 0x1698c80: 0x1696e00, 0x1692e77: 0x1696b90,
}
SLOTS = {
    0x1693036: (0x64e0950, 0x1500d20), 0x16971ef: (0x64e20e8, 0x5d34640),
    0x1698c3a: (0x64e0928, 0x1500a60), 0x1696f11: (0x64e20d0, 0x5d342b0),
    0x1698c99: (0x64e2118, 0x5d34370), 0x1698cc4: (0x64e2118, 0x5d34370),
    0x1698cfa: (0x64e2118, 0x5d34370), 0x1692e90: (0x64e09e0, 0x1505a50),
}
FACTS = {
    0x1693076: "48c74424701f000000", 0x169308b: "48c784248000000019000000",
    0x16930a6: "48c78424900000001b000000", 0x1693149: "b902000000",
    0x169b68f: "807c243800", 0x169b69b: "48b80000000000000080",
    0x169b6b7: "48b80000000000000080", 0x169b65c: "4983c628",
    0x16972ef: "48b80000000000000080", 0x16972fd: "48c70300000000",
    0x1698c5c: "31c9", 0x1698c6e: "ff11", 0x1696f0f: "31d2", 0x1692ea1: "ff11",
}
GOT = {
    0x64e2090: (0x1698e30, "driftsort_main"),
    0x64df480: (0x6355830, "_rjem_malloc"), 0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df498: (0x141e264, "handle_error"), 0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"), 0x64df640: (0x141ca00, "from_utf8_lossy"),
    0x64df6e8: (0x141e3a0, "format_inner"), 0x64df6f8: (0x141e540, "spec_new_impl"),
    0x64df718: (0x141e960, "spec_new_impl"), 0x64e20d0: (0x5d342b0, "rocksdb_checkpoint_create"),
    0x64df730: (0x1680e60, "panic"), 0x64df738: (0x141ed40, "Display"),
    0x64df830: (0x1680c10, "unwrap_failed"), 0x64dfca8: (0x16815e0, "from_utf8"),
    0x64e01c8: (0x1689220, "Utf8Error"), 0x64e2098: (0x1698f80, "driftsort_main"),
    0x64e20e0: (0x5d341d0, "rocksdb_checkpoint_object_create"),
    0x64e20e8: (0x5d34640, "rocksdb_property_value"),
}
# Until 439de00070 the four-unit build outlined both rocksdb calls of
# creation with the CString conversion inside and the twelve-unit build
# reproduced the rest. Then twelve units did the former and the default
# sixteen the latter. Since the rocksdb-checkpoint changes after 89ad137d34
# the sixteen-unit build does both, and check.sh builds once.
CREATION, CREATION_UNITS, MAIN_UNITS = (0x1697060, 0x1696e00), 16, 16
IMPORTS = {0x64df508: "memcpy", 0x64df568: "memmove", 0x64df698: "strlen",
           0x64df9f8: "bcmp", 0x64dfb50: "memcmp", 0x64e20d8: "free"}


def check(image):
    slots = image.relative()
    for site, addr, data in PROPS:
        require(relative(image, site, bytes.fromhex("488d05")) == addr and
                at(image, addr, len(data)) == data, f"property {site:#x}")
    for site, addr in CALLS.items():
        require(relative(image, site, b"\xe8") == addr, f"call {site:#x}")
    for site, (slot, addr) in SLOTS.items():
        require(relative(image, site, b"\xff\x15") == slot and slots[slot] == addr, f"slot {site:#x}")
    for site, raw in FACTS.items():
        require(at(image, site, len(raw)//2).hex() == raw, f"fact {site:#x}")
    require(relative(image, 0x1693056, b"\x0f\x85") == 0x1693168, "skip")
    require(relative(image, 0x1698c4d, b"\x48\x8d\x35") == 0x4659e8 and
            at(image, 0x4659e8, 10) == b"remove_dir", "stale path")
    require(at(image, 0x169b694, 2) == b"\x74\x9a", "present")


def controls(image):
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    mutations = ([s+1 for s in CALLS] + [s+2 for s in SLOTS] + list(FACTS)
                 + [a for _, a, _ in PROPS] + [0x1693058, 0x4659e8, 0x169b695])
    for addr in mutations:
        ix = image.offset(addr)
        changed.blob[ix] ^= 1
        try:
            check(changed)
        except ValueError:
            pass
        else:
            raise ValueError(f"undetected operand mutation {addr:#x}")
        changed.blob[ix] ^= 1
    print(len(mutations), "rejected operand, branch, property and instruction changes")


def objects(directory, binary=None):
    deps = directory / "release/deps"
    binary = binary or deps.parent / "checkpoint-properties"
    stem, = [p.name for p in deps.glob("checkpoint_properties-*") if p.samefile(binary)]
    suffix = stem.split("-")[-1]
    symbols = {line.split()[3] for line in subprocess.check_output(
        ["nm", "-S", "--defined-only", binary], text=True).splitlines() if len(line.split()) == 4}
    exports, data_symbols = {}, {}
    files = [*deps.glob(stem+".checkpoint_properties.*.o"),
             *deps.glob("*-"+suffix+".node115_rocksdb_checkpoint-*.o")]
    for file in sorted(files):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            exports[name] = obj, sec
        for name, sec, pos in obj.labels:
            if name and sec and not name.startswith(".") and sec.startswith((".rodata", ".data")):
                data_symbols[name] = (obj, sec, pos)
            if sec in obj.functions and not pos and name != sec:
                exports[name] = obj, sec
    return exports, symbols, data_symbols


def caption(name):
    # Keep full labels during binding. Only strip per-build anonymous hashes
    # and ThinLTO local suffixes from displayed symbol names in the report.
    return re.sub(r"(anon\.)[0-9a-f]{32}\.", r"\1", re.sub(r"\.llvm\.\d+$", "", name))


def stable(name):
    # Cargo hashes the absolute path of path dependencies outside a packet's
    # workspace into -C metadata, so legacy 17h<16 hex>E symbol hashes change
    # with the clone directory, and so does the index of an anonymous constant
    # (anon.N, .Lanon.N), which follows the order of those symbol names.
    # Records drop both; the bytes, Location or vtable recorded with an
    # anonymous reference still identify it.
    name = re.sub(r"anon\.\d+", "anon", caption(name))
    return re.sub(r"17h[0-9a-f]{16}E", "E", name)


def rebuild(image, directory, creation):
    exports, symbols, data_symbols = objects(directory)
    slots = image.relative()
    check(image)
    controls(image)

    def body(source):
        return source[0].functions[source[1]]

    def symbol(source):
        return body(source)[0]

    def root(pattern):
        sources = {source for name, source in exports.items() if name in symbols and pattern in name}
        single, = sources
        return single

    def child(obj, ref):
        label, sec, pos = ref
        require(not pos, "interior reference")
        return (obj, sec) if sec in obj.functions else exports[label]

    def edge(source, off):
        obj, sec = source
        ref, = [r for n, kind, addend, r in obj.edges(sec) if n == off and kind == 4 and addend == -4]
        return child(obj, ref)

    # The main build outlines the property collector. Follow its
    # actual call operand to the FromIterator body and its descendants.
    props = root("node115_rocksdb_checkpoint10properties17")
    require(len(body(props)[1]) == 110, "property root")
    outer = edge(props, 97)
    require("9from_iter" in symbol(outer), "outer collection child")
    queue = [(CALLS[0x1693117], outer)]

    # The target's creation 0x1698c00 calls both rocksdb functions out of
    # line (0x1698c15, 0x1698c80), and the creation build must do the same.
    # Bind each call by the symbol of its PLT32 relocation, not its offset.
    create_exports, create_symbols, create_data = objects(creation.parent.parent.parent, creation)
    create, = {src for name, src in create_exports.items()
               if name in create_symbols and "node115_rocksdb_checkpoint6create17" in name}
    obj, sec = create
    for site, tag in [(0x1698c15, "Checkpoint3new"), (0x1698c80, "Checkpoint17create_checkpoint")]:
        refs = [ref for n, k, a, ref in obj.edges(sec) if (k, a) == (4, -4) and tag in ref[0]]
        require(len(refs) == 1, f"checkpoint call {tag}")
        label, key, pos = refs[0]
        src = (obj, key) if key in obj.functions else create_exports[label]
        require(not pos and tag in symbol(src), "checkpoint child")
        queue.append((CALLS[site], src))

    # The same nested map drop is reachable in the test and checkpoint paths.
    def drops(pattern):
        return {ref[0] for name, (obj, sec) in exports.items() if name in symbols and pattern in name
                for _, kind, _, ref in obj.edges(sec) if kind == 4 and "BTreeMap" in ref[0] and "4drop17" in ref[0]}

    drop, = drops("checkpoint_properties4main17") & drops("checkpoint14checkpoint_evm17")
    queue.append((CALLS[0x1693124], exports[drop]))

    records, rebuilt, seen = [], bytearray(), {}
    while queue:
        va, source = queue.pop(0)
        obj, sec = source
        name, code, rels = body(source)
        if va in seen:
            require(seen[va] == (code, rels), "inconsistent child")
            continue
        seen[va] = code, rels
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        matched = result and result["relocation_qualified"]
        require(matched, f"changed comparison {va:#x}")
        bindings = []
        for pos, kind, add, ref in obj.edges(sec):
            label, key, index = ref
            binding = dict(offset=pos, symbol=stable(label))
            bindings.append(binding)
            if not matched:
                continue
            require(kind in (2, 4, 9) and add in (-4, 12), "unexpected relocation")
            dest = va + pos + 4 + signed(target, pos)
            binding["destination"] = hex(dest)
            if kind == 4:
                require(add == -4, "call addend")
                if dest == 0x63f0a50:
                    require(label == "_Unwind_Resume", "unwind target")
                else:
                    queue.append((dest, child(obj, ref)))
            elif kind == 9:
                require(add == -4, "GOT addend")
                if dest in IMPORTS:
                    require(label == import_name(image, dest) == IMPORTS[dest], "libc target")
                else:
                    callee, hint = GOT[dest]
                    require(slots[dest] == callee and hint in label, f"slot {dest:#x}")
                    binding["callee"] = hex(callee)
            else:
                owner = obj
                if not key:
                    owner, key, index = (create_data if va in CREATION else data_symbols)[label]
                start = index + add + 4
                require(start >= 0, "negative data offset")
                raw = owner.data[key][start:]
                if dest in slots:
                    loc = image.location(dest, slots)
                    require(raw[8:24] == at(image, dest+8, 16), f"location fields {label} {dest:#x}")
                    ptr, = [row for row in owner.edges(key) if row[0] == start]
                    _, path, base = ptr[3]
                    if not path:
                        owner, path, base = (create_data if va in CREATION else data_symbols)[ptr[3][0]]
                    index = base + ptr[2]
                    length, = struct.unpack_from("<Q", raw, 8)
                    require(owner.data[path][index:index+length] == at(image, slots[dest], length),
                            "source path")
                    binding["location"] = loc
                else:
                    if key.startswith(".rodata.str"):
                        raw = raw.split(b"\0", 1)[0]+b"\0"
                    require(raw and raw == at(image, dest, len(raw)), f"data {dest:#x}")
                    binding["literal_hex"] = raw.hex()
        if matched:
            changed = bytearray(code)
            changed[0] ^= 1
            require(not compare(changed, target, masks)["relocation_qualified"], "entry mutation")
        records.append(dict(codegen_units=CREATION_UNITS if va in CREATION else MAIN_UNITS,
                            start=va, end=end, symbol=stable(name), source_size=len(code), target_hex=target.hex(),
                            target_body_sha256=sha(target), source_offset=len(rebuilt),
                            source_body_sha256=sha(code), comparison=result, bindings=bindings, relocations=masks))
        rebuilt.extend(code)
        print(hex(va), len(code), len(target), result and result["raw_equal_bytes"], bool(matched))
    require({0x16991e0, 0x1694390, 0x169b590, 0x16971b0} <= seen.keys(), "property chain")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    inventory = []
    for va in sorted(seen.keys() | {0x1692ff0, 0x16941e0, 0x1692ca0, 0x1698c00}):
        _, end = image.exact_fde(va)
        raw = at(image, va, end-va)
        ins = list(decoder.disasm(raw, va))
        require(sum(i.size for i in ins) == len(raw), "partial decode")
        inventory.append(dict(start=va, end=end, sha256=sha(raw), instructions=len(ins)))
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    prior = {0x1692720, 0x1693570, 0x1694e60, 0x1695210, 0x16956d0, 0x1697060}
    windows = [dict(start=r["start"], end=r["end"]) for r in records
               if r["comparison"] and r["comparison"]["relocation_qualified"] and r["start"] not in prior]
    return dict(target_sha256=SHA256, inventory=inventory, records=records, windows=windows), rebuilt.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("creation", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, hex_data = rebuild(load_image(), args.directory, args.creation)
    for file, data in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", hex_data)]:
        if args.write:
            (HERE / file).write_text(data)
        require((HERE / file).read_text() == data, file)
    print(len(report["inventory"]), "complete FDE decodes verified")


if __name__ == "__main__":
    main()
