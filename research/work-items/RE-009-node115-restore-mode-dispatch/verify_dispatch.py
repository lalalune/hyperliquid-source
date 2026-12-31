"""RE-009. Match the two-mode restore, its landing pad, tree and error cleanup."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/("RE-009-node115-"+name)) for name in (
    "restore-height", "current-evm-snapshot", "evm-restore-preflight")]
from verify_restore import trace, RESTORE, LITERALS as PATHS, NAME
from verify_save import (Object, SHA256, at, compare, data, decode, import_name, load_image,
                         relative, require, sha, signed)
from verify_preflight import SLOTS as PRE_SLOTS, ONCE, FREE, UNWIND

OWNER, TREE, ERROR = 0x44e4920, 0x3932230, 0x44e0800
PANIC, UNWRAP, MODE = 0x64df4c0, 0x64df6a0, 0x64f01d8
SLICE, STRING, FORMAT = 0x1699c10, 0x43cd590, 0x64df6e8
SHARD = (SLICE, 0x64e2078, 0x43aa84, FORMAT)
SIDE = (SLICE, 0x44f3c9, FORMAT)
DEST = {
    RESTORE: (
        0x1696d50, 0x648c4f0, 0x43b857, 0x64df6f0, MODE, 0x64e0928, 0x64e0940,
        *SHARD, 0x648b8a8, 0x64e0a18, 0x44dbed0, 0x434739, FORMAT, STRING,
        0x64e0a98, 0x43aa84, FORMAT, FREE, *SHARD, 0x1696b90, 0x64e0950, FREE,
        0x648b8d8, 0x64e0a18, 0x1696b90, 0x63fc108, 0x64e09e0, FREE, MODE,
        *SIDE, 0x64e0950, *SIDE, 0x648b908, 0x64e0a58, FREE, FREE, FREE, FREE,
        *SHARD, 0x648b8a8, 0x64e0a18, FREE, STRING, 0x648b880, 0x46dd7f0,
        0x43aa84, FORMAT, 0x648b890, 0x422f320, FREE, MODE, FREE,
        0x7d31d2, 0x648c5b8, 0x648c520, UNWRAP,
        *ONCE, 0x7d3212, 0x648c5d8, 0x648b8c0, UNWRAP,
        *ONCE, 0x7d3212, 0x648c5d8, 0x648b8f0, UNWRAP,
        *ONCE, 0x7d3212, 0x648c5d8, 0x648b920, UNWRAP,
        0x1500b90, 0x7d3212, 0x648c5d8, 0x648b868, UNWRAP,
        PANIC, FREE, FREE, PANIC, FREE, FREE, PANIC, FREE, PANIC, FREE, OWNER, UNWIND, PANIC),
    OWNER: (FREE, TREE),
    TREE: (0x3907b70, 0x64e2100, 0x3907b70, 0x38f40d0, UNWIND, PANIC),
    ERROR: (),
}
SLOTS = {**PRE_SLOTS,
         0x64e0940: ("DirBuilder7__create", 0x5c8f4c0),
         0x64e0a18: ("4copy17", 0x15028f0), 0x64e0950: ("7is_file17", 0x1500d20),
         0x64e0a98: ("7Display3fmt", 0x1689420), 0x64e09e0: ("5touch17", 0x1505a50),
         0x64e0a58: ("9copy_file17", 0x1505de0)}
DIRECT = {OWNER: "hub_ownership..Owned", TREE: "btree..map..BTreeMap", UNWIND: "_Unwind_Resume",
          0x1696b90: "6marker17", 0x422f320: "12write_height17", 0x1500b90: "6ensure28",
          0x3907b70: "dying_next", 0x38f40d0: "OwnedDbDir"}
LITERALS = {**PATHS, 0x43b857: b"\xc0\0",
            0x7d31d2: b"a Display implementation returned an error unexpectedly",
            0x7d3212: b"called `Result::unwrap()` on an `Err` value"}
VTABLES = {
    0x648c4f0: [(0, 0x44e1160, "drop_in_place"), (24, 0x43cd070, "write_str"),
                (32, 0x43ccf60, "write_char"), (40, 0x44dcd70, "write_fmt")],
    0x648c5b8: [(24, 0x43ccf40, "ErrorNtB5_5Debug")],
    0x648c5d8: [(0, ERROR, "anyhow..Error"), (24, 0x1457040, "anyhow5error")],
}
LOC = {0x648b868: (286, 44), 0x648b890: (317, 27), 0x648b8a8: (291, 13),
       0x648b8c0: (291, 88), 0x648b8d8: (302, 21), 0x648b8f0: (302, 106),
       0x648b908: (309, 29), 0x648b920: (310, 34), 0x63fc108: (256, 23),
       0x648c520: (2916, 14), 0x63fe278: (219, 20)}


def label(name):
    return name.removeprefix(".text.").removeprefix("unlikely.")


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"copy-evm"
    stem, = [p.name for p in deps.glob("copy_evm-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    funcs, definitions, duplicates = {}, {}, set()
    for path in sorted(deps.glob(stem+".*.rcgu.o")):
        if ".copy_evm" not in path.name and ".hub_ownership-" not in path.name:
            continue
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sym, key, pos in obj.labels:
            if key and sym.startswith("anon."):
                definitions[sym] = obj.data[key][pos:]
        for sec, (sym, code, _) in obj.functions.items():
            if live.get(sym) == len(code):
                if sym in funcs:
                    duplicates.add(sym)
                funcs[sym] = obj, sec
    for sym in duplicates:
        del funcs[sym]
    root, = [sym for sym in funcs if "8copy_evm7restore17" in sym]
    obj, sec = funcs[root]
    fields = {o: (label(s), k) for o, _, _, (s, k, _) in obj.edges(sec)}
    owner = fields[2416][0]
    cleanup, key = funcs[owner]
    tree, = [label(s) for o, _, _, (s, _, _) in cleanup.edges(key) if o == 36]
    error, = [label(s) for o, _, _, (s, _, _) in obj.edges(fields[1707][1]) if o == 0]
    require("drop_in_place" in error and "anyhow..Error" in error, "error drop")
    names = {RESTORE: root, OWNER: owner, TREE: tree, ERROR: error}
    return names, funcs, definitions, live


def metadata(im, rel, obj, section, sym, key, pos, add, dest, definitions, names, live):
    if dest in LITERALS:
        want = LITERALS[dest]
        raw = obj.data[key][pos:] if key else definitions[sym]
        require(raw.startswith(want) and at(im, dest, len(want)) == want, "literal")
        return dict(literal=want.hex())
    require(not pos, "unexpected inner symbol")
    if dest in (SLICE, STRING, 0x1696d50, 0x44dbed0, 0x46dd7f0):
        require("Display" in sym and live[label(sym)] == im.exact_fde(dest)[1]-dest, "formatter")
        return dict(formatter=label(sym))
    if dest in VTABLES:
        raw = obj.data[key]
        require(raw == at(im, dest, len(raw)) and len(raw) == VTABLES[dest][-1][0]+8, "layout")
        for (off, va, tag), (o, k, a, (n, _, x)) in zip(
                VTABLES[dest], obj.edges(key), strict=True):
            require((o, k, a, x) == (off, 1, 0, 0) and tag in n and rel[dest+off] == va, "vtable")
            if va in names:
                require(label(n) == names[va], "error destructor")
        return dict(methods=VTABLES[dest])
    if dest in LOC or dest == 0x648b880:
        (o, k, a, (_, other, v)), = obj.edges(key)
        raw = obj.data[key]
        length = int.from_bytes(raw[8:16], "little")
        text = obj.data[other][v+a:v+a+length]
        require(o == 0 and k == 1, "pointer")
        if dest == 0x648b880:
            require(text == NAME and raw == at(im, dest, 16) and
                    at(im, rel[dest], len(NAME)) == text, "height filename")
            return dict(leaf=text.decode())
        original = im.location(dest, rel)
        local = (text.decode(), *struct.unpack("<II", raw[16:]))
        require(original[1:] == LOC[dest], "line and column")
        if dest in (0x648c520, 0x63fe278):
            require(raw == at(im, dest, 24) and text == at(im, rel[dest], length),
                    "sysroot location")
        else:
            require(original[0] == ("base/src/fu.rs" if dest == 0x63fc108 else "db/src/db_home.rs")
                    and local[0] == "hub.rs", "application location")
        return dict(original=original, rebuilt=local)
    require(dest in (0x64f01c0, MODE, 0x63fe250), "unknown static")
    return data(im, rel, obj, sym, key, pos, add, dest, definitions, section)


def verify(directory):
    im = load_image()
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    inventory, facts = trace(im)
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    names, funcs, definitions, live = sources(directory)
    records, rebuilt, children = [], bytearray(), {}
    for start, name in names.items():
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
            require(field == (off, kind, add) and add == (20 if dest == MODE else -4), "field")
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
                else:
                    require(kind == 2, "data")
                    edge.update(metadata(im, rel, obj, section, sym, key, pos, add, dest,
                                         definitions, names, live))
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
