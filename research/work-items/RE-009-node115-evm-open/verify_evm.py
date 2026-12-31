"""Compare the owned EVM open and follow the failed-open error vtable."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"RE-009-node115-archive-joins"))
from verify_join import (FREE, Image, Object, PANIC, SHA256, UNWIND, at, compare, destination,
                         import_name, load_image, relative, require, sha, signed)

OPEN, DROP, DEBUG = 0x4524660, 0x4534020, 0x4545340
ROLES = {OPEN: "EvmState owned RocksDB open", DROP: "RocksDB error string destruction"}
CACHE = (0x64eab30, 0x5d35250, "rocksdb_cache_create_lru")
CACHED = (0x64e2120, 0x5c414a0, "9drop_slow")
OWNER = (0x64e2100, 0x1697d00, "9drop_slow")
DESTROY = (0x64e4fb8, 0x5d35930, "rocksdb_options_destroy")
BEGIN = (0x64e0d10, 0x5c75b60, "begin_panic")
KEEP = (0x4534ac0, None, "OptionsMustOutliveDB")
MESSAGES = {
    723: b"Could not create RocksDB block based options",
    774: b"Could not create RocksDB options",
    824: b"called `Result::unwrap()` on an `Err` value",
    914: b"no entry found for key",
}
LOCATIONS = {
    730: ("src/db_options.rs", 650, 9),
    781: ("src/db_options.rs", 3065, 13),
    838: ("db/src/rocks_db.rs", 58, 49),
    899: ("src/db_options.rs", 56, 86),
    921: ("db/src/owned_db_home.rs", 72, 37),
}
FIELDS = {
    OPEN: {
        173: (0x44699c0, None, "OwnedHome5check"),
        184: (0x64eab28, 0x5d34b20, "rocksdb_block_based_options_create"),
        273: CACHE, 300: (0x64df480, 0x6355830, "_rjem_malloc"),
        349: (0x64eab38, 0x5d35ae0, "rocksdb_block_based_options_set_block_cache"),
        389: CACHED,
        409: (0x64eab40, 0x5d34c40, "rocksdb_block_based_options_set_block_size"),
        415: (0x64e6c58, 0x5d35660, "rocksdb_options_create"),
        458: (0x64e7378, 0x5d34c50, "rocksdb_options_set_create_if_missing"),
        472: (0x64eab48, 0x5d34c60, "rocksdb_options_set_write_buffer_size"),
        485: (0x64eab50, 0x5d356e0, "rocksdb_options_set_block_based_table_factory"),
        547: (0x3d5ed10, None, "7open_cf"),
        628: DESTROY, 638: KEEP, 660: CACHED,
        670: (0x64eab58, 0x5d35410, "rocksdb_block_based_options_destroy"),
        695: CACHED,
        723: (0x944435, "literal", "anon."), 730: (0x64c0f48, "location", "anon."),
        741: BEGIN, 762: (0x64df490, 0x141e251, "handle_alloc_error"),
        774: (0x4578e0, "literal", "anon."), 781: (0x64c0f00, "location", "anon."),
        792: BEGIN, 824: (0x7d3ca8, "literal", "anon."),
        831: (0x648f300, "vtable", "anon."), 838: (0x648f260, "location", "anon."),
        854: (0x64df6a0, 0x1680c30, "result13unwrap_failed"),
        879: CACHE, 899: (0x64c0f30, "location", "anon."),
        905: (0x64df830, 0x1680c10, "option13unwrap_failed"),
        914: (0x7a0590, "literal", "anon."), 921: (0x646e320, "location", "anon."),
        932: (0x64df770, 0x1680bd0, "option13expect_failed"),
        975: OWNER, 986: PANIC, 1012: FREE, 1023: DESTROY, 1036: KEEP,
        1050: (0x64eab60, 0x5d35150, "rocksdb_cache_destroy"), 1088: CACHED,
        1101: (0x45346c0, None, "BlockBasedOptions"), 1129: OWNER, 1137: UNWIND, 1143: PANIC,
    },
    DROP: {16: FREE},
}


def extent(img, start):
    return at(img, start, img.exact_fde(start)[1]-start)


def checked(addr, code, raw, masks):
    result = compare(code, raw, masks)
    require(result["relocation_qualified"], f"instruction mismatch at {addr:#x}")
    for off, (dest, _, _) in FIELDS[addr].items():
        require(addr+off+4+signed(raw, off) == dest, f"displacement {off}")
    return result


def location(image, va):
    count, line, col = struct.unpack("<QII", at(image, va+8, 16))
    name = at(image, image.relative()[va], count).decode()
    if name.endswith("src/db_options.rs"):
        name = "src/db_options.rs"
    return name, line, col


def objects(binary):
    deps = binary.parent/"deps"
    stem, = [p.name for p in deps.glob("evm_open-????????????????") if p.samefile(binary)]
    for p in sorted(deps.glob(stem+".*.rcgu.o")):
        if not any(s in p.name for s in ("evm_open.", "rocksdb-")):
            continue
        buf = p.read_bytes()
        if buf.startswith(b"\x7fELF"):
            yield Object(buf)


def verify(binary):
    node = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    fold = 0x37befd0
    call = 0x37bf00c
    ops = {i.address: i for i in md.disasm(extent(node, fold), fold)}
    require(ops[call].mnemonic == "call" and relative(node, call, b"\xe8") == OPEN, "hub fold")
    linked = Image(binary.read_bytes())
    names = {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            addr, size, _, name = line.split()
            names.setdefault(int(addr, 16), {})[name] = int(size, 16)
    entry, = [va for va, group in names.items() if any("OwnedHome4open17h" in n for n in group)]
    live = {OPEN: entry}
    witnesses = list(objects(binary))
    rows, bodies = [], bytearray()
    supporting = {}
    for start, expected in FIELDS.items():
        va = live[start]
        raw = extent(node, start)
        candidates = [(ob, s) for ob in witnesses for s, (n, c, _) in ob.functions.items()
                      if names[va].get(n) == len(raw) == len(c)]
        (obj, sec), = candidates
        symbol, code, rels = obj.functions[sec]
        require(code == obj.data[sec] and len(raw) == len(extent(linked, va)), "extent")
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        require([o for o, _, _ in rels] == list(expected) and
                compare(code, extent(linked, va), masks)["relocation_qualified"], "linked object")
        ins = list(md.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw), "incomplete decode")
        refs = []
        for field, (o, k, a, (label, key, pos)) in zip(rels, obj.edges(sec), strict=True):
            target, resolved, tag = expected[o]
            kind = 2 if isinstance(resolved, str) else 4 if resolved is None else 9
            require((o, k, a) == field == (o, kind, -4) and code[o:o+4] == bytes(4)
                    and tag in label, f"object field {o} {label}")
            op, = [i for i in ins if i.address+i.size == start+o+4]
            require((op.imm_size if k == 4 else op.disp_size) == 4, "operand width")
            ld = destination(linked, va, o)
            ref = dict(offset=o, destination=target, resolved=resolved, symbol=label)
            if resolved == "literal":
                msg = MESSAGES[o]
                require(at(node, target, len(msg)) == at(linked, ld, len(msg)) == msg, "panic text")
                ref["message"] = msg.decode()
            elif resolved == "location":
                old, new = location(node, target), location(linked, ld)
                require(old == LOCATIONS[o], "node location")
                require(new == {838: ("home.rs", 62, 51), 921: ("home.rs", 47, 30)}.get(o, old),
                        "probe location")
                ref.update(node_location=old, probe_location=new)
            elif resolved == "vtable":
                layout = struct.pack("<QQ", 24, 8)
                require(at(node, target+8, 16) == at(linked, ld+8, 16)
                        == obj.data[key][8:24] == layout and pos == 0, "Error layout")
                entries = []
                for (i, kind, add, (_, child, shift)), (offset, dest, part) in zip(
                        obj.edges(key), [(0, DROP, "string..String"), (24, DEBUG, "fmt..Debug")], strict=True):
                    n = obj.functions[child][0]
                    other = linked.relative()[ld+offset]
                    require((i, kind, add, shift) == (offset, 1, 0, 0)
                            and part in n and n in names[other]
                            and node.relative()[target+i] == dest, "Error vtable")
                    live[dest] = other
                    entries.append(dict(offset=i, destination=dest, symbol=n))
                ref["entries"] = entries
            elif target == UNWIND[0]:
                for img, stub in ((node, target), (linked, ld)):
                    require(import_name(img, relative(img, stub, b"\xff\x25"), True) == tag, "PLT")
            else:
                if k == 9:
                    require(node.relative()[target] == resolved, "GOT")
                    ld = linked.relative()[ld]
                name = label.removeprefix(".text.unlikely.").removeprefix(".text.")
                require(name in names[ld], f"linked {name}")
                if k == 4 or tag == "9drop_slow":
                    require(live.setdefault(resolved or target, ld) == ld, "inconsistent call")
            refs.append(ref)
        comparison = checked(start, code, raw, masks)
        for i in range(len(raw)):
            changed = bytearray(raw)
            changed[i] ^= 1
            try:
                checked(start, code, changed, masks)
            except ValueError:
                continue
            raise ValueError(f"accepted {start+i:#x}")
        rows.append(dict(start=start, end=start+len(raw), role=ROLES[start], symbol=symbol,
                         target_hex=raw.hex(), target_body_sha256=sha(raw),
                         source_offset=len(bodies), source_body_sha256=sha(code),
                         relocations=masks, references=refs, comparison=comparison))
        bodies.extend(code)
    for start, va in live.items():
        if start in FIELDS:
            continue
        raw, other = extent(node, start), extent(linked, va)
        require(len(raw) == len(other), f"child size {start:#x}")
        # Generic code can occur in several objects. Only accept candidates
        # that agree with the final FUNC and each other before relocation.
        hits = {}
        for ob in witnesses:
            for n, code, rels in ob.functions.values():
                if names[va].get(n) != len(raw) or len(code) != len(raw):
                    continue
                masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
                if compare(code, other, masks)["relocation_qualified"]:
                    hits[code] = n, masks
        (code, (name, masks)), = hits.items()
        z = compare(code, raw, masks)
        if start == 0x3d5ed10:
            require(z["non_relocation_difference_offsets"] == [581, 4914]
                    and all((raw[i], code[i]) == (0x8d, 0x8b) for i in (581, 4914)),
                    "open_cf directory error argument")
        else:
            require(z["relocation_qualified"], f"child difference {start:#x}")
        supporting[hex(start)] = dict(symbol=name, target_hex=raw.hex(), source_hex=code.hex(),
                                      relocations=masks, comparison=z)
    require(len(supporting) == 7, "supporting functions")
    return dict(target_sha256=SHA256, caller=call, supporting=supporting,
                records=rows), bodies.hex()+"\n"


def control(binary):
    # The same source with four codegen units reproduces the open_cf
    # cleanup, but loses the second owner load in its enclosing caller.
    node = load_image()
    linked = Image(binary.read_bytes())
    names = {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            addr, size, _, name = line.split()
            names[name] = (int(addr, 16), int(size, 16))
    functions = []
    for ob in objects(binary):
        for sec, (n, code, rels) in ob.functions.items():
            if n in names and ("OwnedHome4open17h" in n or "7open_cf17h" in n):
                functions.append((ob, sec, n, code, rels))
    name, = [n for n in names if "OwnedHome4open17h" in n]
    records = []
    for target, size in [(OPEN, 1142), (0x3d5ed10, 5661)]:
        va, nbytes = names[name]
        ob, sec, _, code, rels = next(f for f in functions if f[2] == name)
        other = extent(linked, va)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        raw = extent(node, target)
        require(len(other) == len(code) == nbytes == size
                and compare(code, other, masks)["relocation_qualified"], "control extent or link")
        row = dict(start=target, source_hex=code.hex(), source_size=size, symbol=name,
                   relocations=masks, target_body_sha256=sha(raw), target_size=len(raw))
        if target == OPEN:
            (off, kind, add, (name, _, _)), = [
                e for e in ob.edges(sec) if "7open_cf17h" in e[3][0]]
            require(len(raw) == 1147 and (kind, add) == (4, -4)
                    and destination(linked, va, off) == names[name][0], "control open call")
            row["comparison"] = "unequal extent"
        else:
            z = compare(code, raw, masks)
            require(z["relocation_qualified"], "control open_cf")
            row["comparison"] = z
        records.append(row)
    return dict(target_sha256=SHA256, codegen_units=4, records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--control", action="store_true")
    args = parser.parse_args()
    if args.control:
        report = control(args.binary)
        outputs = {"control.json": json.dumps(report, indent=2, sort_keys=True)+"\n"}
    else:
        report, text = verify(args.binary)
        outputs = {"records.json": json.dumps(report, indent=2, sort_keys=True)+"\n", "rebuilt.hex": text}
    for filename, value in outputs.items():
        path = HERE/filename
        if args.write:
            path.write_text(value)
        require(path.read_text() == value, filename)
    print(SHA256, "Capstone", cs.__version__)
    if args.control:
        print("4 CGUs: unequal EVM open 1142 vs 1147, verified 5661-byte open_cf")
    else:
        for row in report["records"]:
            c = row["comparison"]
            print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
                  len(row["references"]), "operands, all byte mutations rejected")
        print("8 CGUs: six supporting matches, open_cf differs at +581 and +4914")
