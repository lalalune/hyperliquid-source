"""RE-009. Compare the 48-byte EVM descriptor preparation, its vtables and cleanup."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / ("RE-009-node115-" + name)) for name in (
    "owned-evm-restore", "evm-hub-release", "current-evm-snapshot")]
from verify_restore_chain import trace
from verify_release import OWNER, FIELDS
from verify_save import (Object, SHA256, at, compare, data, decode, import_name, load_image,
                         relative, require, sha, signed)

PRE, DROP, STR, CHAR, FMT = 0x38b3830, 0x38f6c70, 0x37be4d0, 0x37be3c0, 0x44dcd70
TABLE, DISPLAY, STRING = 0x646ea90, 0x1696d50, 0x37be6f0
FREE, UNWIND = 0x64df4a0, 0x63f0a50
ONCE = (0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0)
DEST = {
    PRE: (DISPLAY, TABLE, 0x43b857, 0x64df6f0, 0x64e0928, 0x64f01d8, STRING, 0x64e2078,
          0x43aa84, 0x64df6e8, 0x64e0928, 0x4659e8, 0x1561530, FREE, FREE, 0x7a15ae,
          0x646ead8, 0x646eac0, 0x64df6a0, *ONCE, *ONCE, FREE, FREE, OWNER, UNWIND, 0x64df4c0),
    DROP: (FREE,), DISPLAY: (0x64df720,), STRING: (0x64df720,), FMT: (0x648c4f0, 0x64df6f0),
    OWNER: tuple(FIELDS[OWNER].values()),
}
SLOTS = {
    FREE: ("_rjem_sdallocx", 0x635de30), 0x64df4c0: ("panic_in_cleanup", 0x1680cab),
    0x64df6f0: ("fmt5write", 0x1680500), 0x64e0928: ("6is_dir", 0x1500a60),
    0x64e2078: ("RocksDbShard", 0x1696db0), 0x64df6e8: ("format_inner", 0x141e3a0),
    0x64df6a0: ("unwrap_failed", 0x1680c30), 0x64df9f0: ("Once4call", 0x5c87d50),
    0x64df720: ("Formatter3pad", 0x167fa70), 0x64e2100: ("drop_slow", 0x1697d00),
}
DIRECT = {0x1561530: "6remove17", OWNER: "hub_ownership..Owned", UNWIND: "_Unwind_Resume",
          0x3907b70: "dying_next", 0x38f40d0: "OwnedDbDir"}
LITERALS = {0x43b857: b"\xc0\0", 0x43aa84: b"\xc0\x01/\xc0\0", 0x4659e8: b"remove_dir",
            0x7a15ae: b"a Display implementation returned an error unexpectedly"}


def resolve(directory, im):
    deps = directory/"release/deps"
    binary = deps.parent/"preflight-evm"
    stem, = [p.name for p in deps.glob("preflight_evm-*") if p.samefile(binary)]
    live = {(s.split()[-1], int(s.split()[1], 16))
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    path, = deps.glob(stem+".preflight_evm.*.rcgu.o")
    obj = Object(path.read_bytes())
    root, = [k for k, (n, _, _) in obj.functions.items() if "9preflight17" in n]
    sections = {PRE: root}
    fields = {o: key for o, _, _, (_, key, _) in obj.edges(root)}
    sections.update({DISPLAY: fields[64], STRING: fields[180], OWNER: fields[639]})
    rel, table = im.relative(), fields[76]
    require(obj.data[table] == at(im, TABLE, 48), "String sink layout")
    for (want, addr, tag), (o, kind, a, (n, key, pos)) in zip(
            [(0, DROP, "drop_in_place"), (24, STR, "write_str"),
             (32, CHAR, "write_char"), (40, FMT, "write_fmt")], obj.edges(table), strict=True):
        require((o, kind, a, pos) == (want, 1, 0, 0) and rel[TABLE+o] == addr and tag in n,
                "String vtable slot")
        sections[addr] = key
    for key in sections.values():
        name, body, _ = obj.functions[key]
        require((name, len(body)) in live, f"live FUNC {name}")
    return obj, sections, table


def verify(directory):
    im = load_image()
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    inventory, facts = trace(im)
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    obj, sections, table = resolve(directory, im)
    rebuilt, records = bytearray(), []
    for start in (PRE, DROP, DISPLAY, STRING, OWNER, FMT, STR, CHAR):
        section = sections[start]
        name, body, fields = obj.functions[section]
        require(obj.data[section] == body, "source extent")
        target, ins = decode(im, md, start)
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        refs, result = [], None
        if start in DEST:
            result = compare(body, target, masks)
            require(result["relocation_qualified"], f"body {start:#x}")
            for field, (off, kind, add, (sym, key, pos)), dest in zip(
                    fields, obj.edges(section), DEST[start], strict=True):
                require(field == (off, kind, add) and add == (20 if dest == 0x64f01d8 else -4),
                        "field")
                require(body[off:off+4] == bytes(4) and start+off+4+signed(target, off) == dest,
                        f"operand {start:#x} + {off} got {start+off+4+signed(target,off):#x}, expected {dest:#x}")
                op, = [i for i in ins if i.address+i.size == start+off+4]
                edge = dict(site=op.address, destination=dest, symbol=sym)
                if dest in DIRECT:
                    require(kind == 4 and op.mnemonic == "call" and op.imm_size == 4 and not pos and
                            DIRECT[dest] in sym, "direct call")
                    if dest == OWNER:
                        require(key == sections[dest], "landing pad")
                else:
                    require(op.disp_size == 4 and "rip" in op.op_str, "RIP field")
                    if dest in SLOTS:
                        tag, addr = SLOTS[dest]
                        require(kind == 9 and not pos and tag in sym and rel[dest] == addr, "GOT")
                        edge["resolved"] = addr
                    else:
                        require(kind == 2, "data")
                        if dest in LITERALS:
                            lit = LITERALS[dest]
                            require(at(im, dest, len(lit)) == obj.data[key][pos:pos+len(lit)] == lit,
                                    "literal")
                            edge["bytes"] = lit.hex()
                        elif dest == 0x648c4f0:
                            # The target shares write_fmt across different String vtables.
                            require(key == table and not pos and at(im, dest, 48) == obj.data[table],
                                    "secondary sink")
                            members = [rel[dest+i] for i in (0, 24, 32, 40)]
                            require(members == [0x44e1160, 0x43cd070, 0x43ccf60, FMT], "inner sink")
                            edge["secondary_table"] = members
                        elif dest in (TABLE, DISPLAY, STRING):
                            require(not pos and key == (table if dest == TABLE else sections[dest]),
                                    "formatter binding")
                        elif dest == 0x646ead8:
                            require(obj.data[key] == at(im, dest, 32), "fmt error vtable")
                            (x, k, a, (label, _, v)), = obj.edges(key)
                            require((x, k, a, v) == (24, 1, 0, 0) and "ErrorNtB5_5Debug" in label
                                    and rel[dest+24] == 0x37be350, "error callback")
                            edge["debug"] = rel[dest+24]
                        elif dest == 0x646eac0:
                            loc = im.location(dest, rel)
                            raw = obj.data[key]
                            (x, k, a, (_, string, v)), = obj.edges(key)
                            require((x, k) == (0, 1) and raw == at(im, dest, 24) and
                                    loc == ("library/alloc/src/string.rs", 2916, 14) and
                                    loc[0].encode() in obj.data[string][a+v:a+v+75], "display panic")
                            edge["location"] = loc
                        else:
                            edge.update(data(im, rel, obj, sym, key, pos, add, dest, {}, section))
                refs.append(edge)
            for i in range(len(target)):
                bad = bytearray(target)
                bad[i] ^= 1
                covered = [(o, dest) for (o, _, _), dest in zip(fields, DEST[start]) if o <= i < o+4]
                require(compare(body, bad, masks)["relocation_qualified"] == bool(covered), "mask")
                if covered:
                    (off, expected), = covered
                    require(start+off+4+signed(bad, off) != expected, "redirect")
        else:
            require(start in (STR, CHAR) and len(body) != len(target), "review sink change")
        records.append(dict(start=start, end=start+len(target), instructions=len(ins), symbol=name,
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_size=len(body),
                            source_body_sha256=sha(body), comparison=result, relocations=masks,
                            references=refs))
        rebuilt.extend(body)
    return dict(target_sha256=SHA256, capstone=cs.__version__, inventory=inventory,
                observations=facts, records=records), rebuilt.hex()+"\n"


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
