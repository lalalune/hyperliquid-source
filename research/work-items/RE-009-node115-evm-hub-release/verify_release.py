"""RE-009. Trace the EVM constructor's input, temporary and two drop guards."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import (Object, SHA256, at, compare, import_name, load_image, relative,
                    require, sha, signed)

BUILD, OWNER, INNER = 0x38b3ad0, 0x38fe5f0, 0x38ea850
DIR, DB, NEXT = 0x38f40d0, 0x38f3ad0, 0x3907b70
UNWIND = 0x63f0a50
XREFS = {
    OWNER: (0x38b3aae, 0x38b3dac, 0x38b3f79, 0x3916006),
    INNER: (0x38b3f2f,),
    DIR: (0x38fe6d3, 0x39322f3),
    DB: (0x38ea933, 0x38eeed3, 0x392e603),
}
SLOTS = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
         0x64e2100: 0x1697d00, 0x64e20f0: 0x1697b60}
FIELDS = {
    OWNER: {28: 0x64df4a0, 122: NEXT, 138: 0x64e2100, 167: NEXT, 228: DIR,
            236: UNWIND, 242: 0x64df4c0},
    INNER: {29: 0x64df4a0, 123: NEXT, 139: 0x64e20f0, 167: NEXT, 228: DB,
            236: UNWIND, 242: 0x64df4c0},
    DIR: {21: NEXT, 38: 0x64e2100, 71: NEXT},
    DB: {21: NEXT, 38: 0x64e20f0, 71: NEXT},
}
LABELS = {NEXT: "dying_next", UNWIND: "_Unwind_Resume", 0x64df4a0: "_rjem_sdallocx",
          DIR: "OwnedDbDir", DB: "OwnedDatabase", 0x64df4c0: "panic_in_cleanup",
          0x64e2100: "drop_slow", 0x64e20f0: "drop_slow"}


def inspect(im, md):
    rel = im.relative()
    require(all(rel[k] == v for k, v in SLOTS.items()), "GOT")
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    section = im.named[".text"]
    start = section["address"]
    text = at(im, start, section["size"])
    found = {x: [] for x in XREFS}
    for match in re.compile(rb"[\xe8\xe9]").finditer(text, 0, len(text)-4):
        off = match.start()
        dest = start+off+5+signed(text, off+1)
        if dest in found:
            found[dest].append(start+off)
    require(all(tuple(found[x]) == expected for x, expected in XREFS.items()), "xrefs")
    functions, sites = {}, {}
    for dest, callers in XREFS.items():
        for addr in callers:
            base, end = im.fde(addr)
            if base not in functions:
                raw = at(im, base, end-base)
                ops = list(md.disasm(raw, base))
                require(sum(op.size for op in ops) == len(raw), "caller")
                sites.update({op.address: op for op in ops})
                functions[base] = dict(end=end, sha256=sha(raw))
            require(sites[addr].mnemonic == "call" and sites[addr].op_str == hex(dest), "caller edge")
    context = {}
    for addr in (0x38b3ae1, 0x38b3b7f, 0x38b3b84, 0x38b3b8c, 0x38b3b94, 0x38b3bdf, 0x38b3be9,
                 0x38b3d27, 0x38b3d2c, 0x38b3d31, 0x38b3d36, 0x38b3d3b, 0x38b3d44, 0x38b3d4d,
                 0x38b3d52, 0x38b3d57, 0x38b3d5c, 0x38b3d61, 0x38b3d73, 0x38b3d78, 0x38b3d7d,
                 0x38b3d82, 0x38b3d87, 0x38b3d8b, 0x38b3d8f, 0x38b3d93, 0x38b3da9,
                 0x38b3dac, 0x38b3f2a, 0x38b3f2f, 0x38b3f76, 0x38b3f79):
        op = sites[addr]
        context[addr] = (op.bytes.hex(), op.mnemonic, op.op_str)
    require(sites[0x38b3be9].op_str == "0x37befd0" and sites[0x38b3b94].bytes[-1] == 2, "fold")
    require(relative(im, 0x38b3d61, b"\xff\x15") == 0x64df480, "allocate")
    return dict(xrefs=XREFS, slots=SLOTS, callers=functions, constructor=context)


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"evm-hub-release"
    stem, = [p.name for p in deps.glob("evm_hub_release-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    selected = {}
    for path in deps.glob(stem+".evm_hub_release.*.rcgu.o"):
        obj = Object(path.read_bytes())
        for sec, (name, code, _) in obj.functions.items():
            if live.get(name) != len(code) or "drop_in_place" not in name:
                continue
            if "drop_in_place$LT$node115_rocksdb_checkpoint..owned..OwnedHome" in name:
                va = OWNER
            elif "drop_in_place$LT$alloc..sync..ArcInner$LT$node115_rocksdb_checkpoint..hub..NativeHub" in name:
                va = INNER
            elif "DropGuard" in name and "RocksDbShard" in name and "OwnedDbDir" in name:
                va = DIR
            elif "DropGuard" in name and "RocksDbShard" in name and "OwnedDatabase" in name:
                va = DB
            else:
                continue
            require(va not in selected, "duplicate drop")
            selected[va] = obj, sec
    require(set(selected) == set(FIELDS), "live drop symbols")
    return selected


def verify(directory):
    im = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    evidence = inspect(im, md)
    exports = sources(directory)
    records, rebuilt, slow = [], bytearray(), {}
    for start, edges in FIELDS.items():
        obj, section = exports[start]
        label, source, fields = obj.functions[section]
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        ins = list(md.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw) and obj.data[section] == source, "extent")
        refs = []
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        require(len(source) == len(raw) and [o for o, _, _ in fields] == list(edges), "fields")
        for field, (off, kind, add, (name, sec, pos)) in zip(fields, obj.edges(section), strict=True):
            dest = edges[off]
            require((off, kind, add) == field and add == -4 and not pos and LABELS[dest] in name,
                    "binding")
            op, = [i for i in ins if i.address+i.size == start+off+4]
            require(source[off:off+4] == bytes(4) and start+off+4+signed(raw, off) == dest,
                    "displacement")
            if dest in SLOTS:
                require(kind == 9 and op.disp_size == 4, "GOT field")
                if dest in (0x64e2100, 0x64e20f0):
                    require(op.mnemonic == "mov" and op.op_str.startswith("r15, ") and
                            sum(i.mnemonic == "call" and i.op_str == "r15" for i in ins) == 1, "Arc")
                    require(slow.setdefault(dest, name) == name, "parent / guard disagreement")
                else:
                    require(op.mnemonic == "call", "indirect")
            else:
                require(kind == 4 and op.mnemonic == "call" and op.imm_size == 4, "direct")
                if dest in (DIR, DB):
                    require((obj, sec) == exports[dest], "wrong guard")
            refs.append(dict(site=op.address, symbol=name, destination=dest))
        result = compare(source, raw, masks)
        require(result["relocation_qualified"], "body")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            covered = [o for o in edges if o <= i < o+4]
            require(compare(source, bad, masks)["relocation_qualified"] == bool(covered), "mask")
            if covered:
                off, = covered
                require(start+off+4+signed(bad, off) != edges[off], "redirect")
        records.append(dict(start=start, end=end, instructions=len(ins), symbol=label,
                            target_hex=raw.hex(), target_body_sha256=sha(raw),
                            source_offset=len(rebuilt), source_size=len(source),
                            source_body_sha256=sha(source), comparison=result,
                            relocations=masks, references=refs))
        rebuilt.extend(source)
    require(len(set(slow.values())) == 2, "shared slow drop")
    directory_guard, db_guard = (obj.functions[sec][1] for obj, sec in (exports[DIR], exports[DB]))
    require(directory_guard == db_guard and FIELDS[DIR][38] != FIELDS[DB][38], "guard control")
    return dict(target_sha256=SHA256, capstone=cs.__version__, evidence=evidence,
                records=records), rebuilt.hex()+"\n"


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
    for path, body in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body, encoding="utf-8")
        require((HERE/path).read_text(encoding="utf-8") == body, path)


if __name__ == "__main__":
    main()
