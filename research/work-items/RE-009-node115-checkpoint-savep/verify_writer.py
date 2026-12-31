"""RE-009. Check two savep writers reached from EVM restore and checkpoint hashes."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/("RE-009-node115-"+name)) for name in (
    "restore-height", "current-evm-snapshot", "checkpoint-hash-cache")]
from verify_restore import trace, PAIRS
from verify_save import (Object, SHA256, at, compare, decode, import_name, load_image,
                         relative, require, sha, signed)
from verify_cache import trace as hashes

HASH, HEIGHT, JSON, RMP = 0x422f030, 0x422f320, 0x422f670, 0x422f740
UNWIND, FREE, PANIC, ALLOC = 0x63f0a50, 0x64df4a0, 0x64df4c0, 0x64df480
ERROR, TABLE, LOCATION, PAIR, IO = 0x43034f0, 0x944284, 0x6484180, 0x7c9625, 0x4232440
EXT = (0x64e0938, 0x4659e5, 0x159fca0)
PUBLISH = (0x64e0028, 0x64e09e8, FREE, FREE)
FAIL = (0x64df498, FREE, UNWIND)
DEST = {
    HASH: (*EXT, 0x38c20b0, ALLOC, 0x7c809e, 0x38c2230, *PUBLISH, JSON, FREE, RMP, *FAIL),
    HEIGHT: (*EXT, 0x3d517e0, ALLOC, 0x4301950, 0x64df508, *PUBLISH, RMP,
             0x43bd910, 0x64df508, JSON, *FAIL),
    JSON: (0x46dd7f0, 0x64e01a8, 0x44e417, ERROR, FREE, IO, FREE, FREE, UNWIND,
           0x42327b0, UNWIND, PANIC),
    RMP: (0x46dd7f0, 0x64e0a48, 0x44e417, ERROR, IO, FREE, 0x4232760, UNWIND, PANIC),
    0x4301950: (PAIR, PAIR, PAIR, LOCATION, 0x64df848, LOCATION, 0x64df520),
    0x42327b0: (FREE, IO, FREE, FREE, UNWIND),
    0x4232760: (IO, FREE),
    ERROR: (0x64df6e8, 0x43030c0, 0x4303130),
    0x4303130: (0x64e00b8, 0x4303170),
    0x5c3f000: (TABLE, 0x5c3edf0, 0x4473dd, 0x64df6f0, 0x5c3edd0, 0x435e42,
                0x64df6f0, 0x944342, 0x944356),
    0x5c3edf0: (0x944396,),
    0x5c3edd0: (0x64df720,),
}
SLOTS = {
    0x64e0938: ("Components", 0x5cab560), ALLOC: ("_rjem_malloc", 0x6355830),
    0x64e0028: ("ensure_dirs", 0x15020f0), 0x64e09e8: ("write_file", 0x15024a0),
    FREE: ("_rjem_sdallocx", 0x635de30), 0x64df498: ("handle_error", 0x141e264),
    0x64e01a8: ("serde_json..error..Error", 0x5c54b60),
    0x64e0a48: ("rmp_serde..encode..Error", 0x5c3f000),
    PANIC: ("panic_in_cleanup", 0x1680cab), 0x64df6e8: ("format_inner", 0x141e3a0),
    0x64df720: ("Formatter3pad", 0x167fa70), 0x64df6f0: ("fmt5write", 0x1680500),
    0x64df848: ("panic_const_sub_overflow", 0x1681e40),
    0x64df520: ("panic_const_add_overflow", 0x1681da0),
    0x64e00b8: ("Backtrace7capture", 0x5c8afb0),
}
DIRECT = {
    UNWIND: "_Unwind_Resume", 0x159fca0: "eq_ignore_ascii_case",
    0x38c20b0: "LtHashes", 0x38c2230: "LtHashes", 0x3d517e0: "write_uint",
    0x4301950: "itoa..private..Sealed", 0x43bd910: "do_reserve",
    JSON: "5savep28", RMP: "5savep28", IO: "io..error..Error",
    ERROR: "10format_err", 0x42327b0: "serde_json..error..Error",
    0x4232760: "rmp_serde..encode..Error", 0x43030c0: "3msg17",
    0x4303130: "3msg17", 0x4303170: "9construct17",
}
DISPLAY = {0x46dd7f0, 0x5c3edf0, 0x5c3edd0}
LITERALS = {
    0x4659e5: b"rmp", 0x7c809e: b"  ", PAIR: PAIRS,
    0x44e417: b"\x06savep \xc0\x02: \xc0\0", 0x4473dd: b"\x15invalid value write: \xc0\0",
    0x435e42: b"!serialize data model is invalid: \xc0\0",
    0x944342: b"depth limit exceeded",
    0x944356: b"attempt to serialize struct, sequence or map with unknown length",
    0x944396: b"error while writing multi-byte MessagePack value",
}



def label(name):
    return name.removeprefix(".text.").removeprefix("unlikely.")


def sources(directory):
    deps = directory/"deps"
    binary = deps.parent/"save-height"
    stem, = [p.name for p in deps.glob("save_height-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    funcs, duplicates = {}, set()
    for path in sorted(deps.glob(stem+".*.rcgu.o")):
        if not any("."+s in path.name for s in (
                "save_height", "rmp", "serde_json-", "itoa-", "hub_ownership-")):
            continue
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (sym, code, _) in obj.functions.items():
            if live.get(sym) == len(code):
                if sym in funcs:
                    duplicates.add(sym)
                funcs[sym] = obj, sec
    for sym in duplicates:
        del funcs[sym]
    names = {}
    for va in (HASH, HEIGHT):
        size = {HASH: 740, HEIGHT: 834}[va]
        name, = [s for s in funcs if "11save_height5savep17" in s and live[s] == size]
        names[va] = name
    # Follow the specific symbols selected by the two rooted call graphs.
    for va, dests in DEST.items():
        obj, sec = funcs[names[va]]
        for dest, (_, _, _, (s, _, _)) in zip(dests, obj.edges(sec), strict=True):
            addr = SLOTS[dest][1] if dest in SLOTS else dest
            if addr in DEST:
                require(names.setdefault(addr, label(s)) == label(s), "shared callee")
    return names, funcs


def metadata(im, rel, obj, section, key, pos, dest, ins):
    if dest in LITERALS:
        want = LITERALS[dest]
        require(at(im, dest, len(want)) == obj.data[key][pos:pos+len(want)] == want, "literal")
        return dict(data_hex=want.hex())
    if dest == TABLE:
        require(not pos and obj.data[key] == bytes(20), "table")
        branches = []
        for offset, (o, kind, add, (_, text, base)) in zip(range(0, 20, 4), obj.edges(key), strict=True):
            require((o, kind, text, base) == (offset, 2, section, 0), "table field")
            pc = TABLE+signed(at(im, TABLE, 20), o)
            require(pc == 0x5c3f000+add-o and pc in {i.address for i in ins}, "switch destination")
            branches.append(pc)
        return dict(branches=branches)
    require(dest == LOCATION, "unknown data")
    file, line, col = im.location(dest, rel)
    require(file.endswith("/itoa/src/lib.rs") and (line, col) == (224, 1), "itoa location")
    n, ln, column = struct.unpack_from("<QII", obj.data[key], pos+8)
    (field, kind, add, (_, path, base)), = obj.edges(key)
    raw = obj.data[path][base+add:base+add+n]
    require((field, kind) == (pos, 1) and raw.endswith(b"/itoa-1.0.11/src/lib.rs")
            and (ln, column) == (line, col), "source")
    return dict(line=line, column=col, path_suffix="itoa/src/lib.rs")



def verify(directory):
    im = load_image()
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    inventory, facts = trace(im)
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    inventory = dict(restore=inventory, cache=hashes(im))
    names, funcs = sources(directory)
    records, rebuilt, children = [], bytearray(), {}
    for start in DEST:
        name = names[start]
        obj, section = funcs[name]
        _, body, fields = obj.functions[section]
        target, ins = decode(im, md, start)
        require(obj.data[section] == body and len(body) == len(target), "extent")
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        result = compare(body, target, masks)
        require(result["relocation_qualified"], f"body {start:#x}")
        refs = []
        for field, (off, kind, add, (sym, key, pos)), dest in zip(
                fields, obj.edges(section), DEST[start], strict=True):
            require(field == (off, kind, add) and add == -4, "field")
            require(body[off:off+4] == bytes(4) and start+off+4+signed(target, off) == dest,
                    f"operand {start:#x} + {off} should address {dest:#x}")
            op, = [i for i in ins if i.address+i.size == start+off+4]
            edge = dict(site=op.address, destination=dest, symbol=sym)
            if dest in DIRECT:
                require(kind == 4 and op.mnemonic in ("call", "jmp") and op.imm_size == 4
                        and not pos and DIRECT[dest] in sym, "direct branch")
                if dest in names:
                    require(label(sym) == names[dest], "callee")
            else:
                require(op.disp_size == 4 and "rip" in op.op_str, "RIP field")
                if dest in SLOTS:
                    tag, addr = SLOTS[dest]
                    require(kind == 9 and not pos and tag in sym and rel[dest] == addr, "GOT")
                    edge["resolved"] = addr
                elif dest == 0x64df508:
                    require(kind == 9 and not pos and import_name(im, dest) == sym == "memcpy", "copy")
                elif dest in DISPLAY:
                    require(kind == 2 and not pos and "core..fmt..Display" in sym, "display")
                else:
                    require(kind == 2, "data")
                    edge.update(metadata(im, rel, obj, section, key, pos, dest, ins))
            refs.append(edge)
            # Preserve separate comparisons for mapped helpers wherever their
            # saved objects are available. No recursive identity assumption.
            va = edge.get("resolved", dest)
            callee = label(sym)
            if callee in funcs and va not in names and va not in children:
                child, sec = funcs[callee]
                _, source, child_fields = child.functions[sec]
                reference, _ = decode(im, md, va)
                offsets = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in child_fields]
                children[va] = dict(symbol=callee, source_hex=source.hex(),
                                    target_hex=reference.hex(), relocations=offsets,
                                    comparison=compare(source, reference, offsets)
                                    if len(source) == len(reference) else None)
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            covered = [(o, dest) for (o, _, _), dest in zip(fields, DEST[start]) if o <= i < o+4]
            require(compare(body, bad, masks)["relocation_qualified"] == bool(covered), "mask")
            if covered:
                (off, expected), = covered
                require(start+off+4+signed(bad, off) != expected, "redirect")
        records.append(dict(start=start, end=start+len(target), instructions=len(ins), symbol=name,
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_size=len(body),
                            source_body_sha256=sha(body), comparison=result, relocations=masks,
                            references=refs))
        rebuilt.extend(body)
    return dict(target_sha256=SHA256, capstone=cs.__version__, inventory=inventory,
                observations=facts, children=children, records=records), rebuilt.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.directory)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["source_size"], row["end"]-row["start"],
              (c["raw_equal_bytes"], "raw equal, all byte changes rejected") if c else "excluded")
    for path, body in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
