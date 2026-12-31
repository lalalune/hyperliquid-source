"""RE-009. Bind EVM constructors, scan seeds and the two release paths."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / ("RE-009-node115-" + name)) for name in (
    "checkpoint-hash-batches", "db-router-construction", "current-evm-snapshot")]
import verify_batches
import verify_routes
from verify_save import (Object, SHA256, at, compare, decode, import_name, load_image,
                         relative, require, sha, signed)

LOAD, CURRENT, SLOW, MAP = 0x38c2690, 0x38f85e0, 0x457c3f0, 0x392e540
# N, hashed constructor, scan, pre-return drop, post-return drop, tree drop
ROWS = (
    (5, 0x3c27f30, 0x3d4acf0, 0x3cf05f0, 0x38ec870, 0x392e6b0),
    (8, 0x3c284f0, 0x3d4b410, 0x3cf0290, 0x38ec5b0, 0x3934540),
    (14, 0x3c28210, 0x3d4a640, 0x3cf2520, 0x38ecfe0, 0x392dd50),
)
FREE, DB, HUB, PANIC, UNWIND = 0x64df4a0, 0x64e20f0, 0x64e6ec8, 0x64df4c0, 0x63f0a50
NEXT, GUARD, WRITER, SOME = 0x3907b70, 0x38f3ad0, 0x3d09a90, 0x38f9130
SLOTS = {FREE: (0x635de30, "_rjem_sdallocx"), DB: (0x1697b60, "drop_slow"),
         HUB: (SLOW, "drop_slow"), PANIC: (0x1680cab, "panic_in_cleanup")}
DIRECT = {NEXT: "dying_next", GUARD: "OwnedDatabase", WRITER: "Option$LT$db_router..Writer",
          UNWIND: "_Unwind_Resume"}
DEST = {CURRENT: (0x38ec870, 0x38ec5b0, 0x38ecfe0, HUB, 0x38ec5b0, 0x38ecfe0, HUB, UNWIND, PANIC),
        MAP: (NEXT, DB, NEXT, GUARD, UNWIND, PANIC)}
for n, _, _, early, late, tree in ROWS:
    DIRECT[late] = f"evm_load..Route$LT${n}_usize"
    DIRECT[tree] = "btree..map..BTreeMap"
    DEST[early] = (FREE, DB, WRITER, tree, WRITER, tree, UNWIND, PANIC)


def sources(binary):
    deps = binary.parent if binary.parent.name == "deps" else binary.parent/"deps"
    stem, = [p.name for p in deps.glob("evm_load-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    found = {}
    for path in sorted(deps.glob(stem+".evm_load.*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (name, code, _) in obj.functions.items():
            if not any(t in name for t in ("evm_load..", "7Current4load17","6hashed17", "BTreeMap", "db_router..Writer")):
                continue
            if live.get(name) == len(code):
                require(name not in found, "ambiguous saved object " + name + ", use a fresh target directory")
                found[name] = obj, sec
    return live, found


def edges(pair):
    obj, sec = pair
    return [sym.removeprefix(".text.") for _, _, _, (sym, _, _) in obj.edges(sec)]


def exports(many, one):
    live, funcs = sources(many)
    solo, single = sources(one)
    result = {}
    result[CURRENT], = [x for name, x in single.items() if "evm_load..Current$GT$" in name]
    loader, = [x for name, x in funcs.items() if "7Current4load17" in name]
    calls = [sym for sym in edges(loader) if "6hashed17" in sym]
    for row, sym in zip(ROWS, calls, strict=True):
        n, ctor, _, early, late, tree = row
        result[early], = [funcs[dep] for dep in edges(funcs[sym]) if DIRECT[late] in dep]
        result[ctor] = funcs[sym]
        result[late], = [x for name, x in funcs.items() if f"evm_load..Hashed$LT${n}_usize" in name]
        child, = set(k for k in edges(result[early]) if DIRECT[tree] in k)
        result[tree] = funcs[child]
    # The owner and database maps look alike. Follow the Arc slow symbol
    # shared with the three route drops and check the guard's type.
    db, = {s for _, _, _, early, _, _ in ROWS for s in edges(result[early]) if "drop_slow" in s}
    result[MAP], = [x for name, x in funcs.items() if "BTreeMap" in name and
                    live[name] == 214 and db in edges(x) and any("OwnedDatabase" in e for e in edges(x))]
    writer, = set(s for s in edges(result[ROWS[0][3]]) if DIRECT[WRITER] in s)
    result[WRITER] = funcs[writer]
    hub, = set(s for s in edges(result[CURRENT]) if "drop_slow" in s)
    require(db != hub and hub in edges(loader) and hub in solo, "distinct hub and table releases")
    result[LOAD] = loader
    return result, db, hub, live[hub], solo


def trace(im, md):
    inventory = verify_batches.trace(im)
    verify_routes.validate(im)
    rel = im.relative()
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume", "unwind")
    require(import_name(im, 0x64df508) == "memcpy" and import_name(im, 0x64df750) == "memset",
            "seed primitives")
    require(import_name(im, 0x64e1248) == "clock_gettime", "clock")
    extra, ops = {}, {}
    for addr in [LOAD, CURRENT, SLOW, MAP, WRITER, SOME, 0x5c842e0, 0x5c84210, 0x14c3950,
                 0x1533e80, 0x14c4d00, *[x for row in ROWS for x in row[1:]]]:
        raw, ins = decode(im, md, addr)
        extra[addr] = dict(end=addr+len(raw), sha256=sha(raw))
        ops.update({i.address: i for i in ins})
    checked = {}

    def expect(addr, mnemonic, operands):
        i = ops[addr]
        require((i.mnemonic, i.op_str) == (mnemonic, operands), f"instruction {addr:#x}")
        checked[addr] = (i.bytes.hex(), i.mnemonic, i.op_str)

    def dests(addr):
        return [int(i.op_str, 16) for i in ops.values() if addr <= i.address < extra[addr]["end"]
                and i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x")
                and not addr <= int(i.op_str, 16) < extra[addr]["end"]]

    for n, ctor, scan, early, late, tree in ROWS:
        require(dests(ctor) == [0x5c842e0, scan, 0x5c842e0, 0x5c84210, early, UNWIND],
                "constructor direct edges")
        expect(ctor+0x2c, "cmp", "dword ptr [rdx], 1")
        expect(ctor+0x74, "mov", "edi, 1")
        expect(ctor+0x83, "lea", "r12, [r14 + 0x20]")
        expect(ctor+0x87, "lea", "r13, [rsp + 0x70]")
        expect(ctor+0x8c, "mov", "edx, 0x810")
        expect(ctor+0x91, "mov", "rdi, r13")
        expect(ctor+0x94, "xor", "esi, esi")
        require(relative(im, ctor+0x96, b"\xff\x15") == 0x64df750, "zero seed")
        expect(ctor+0xa4, "mov", "edx, 0xf4240")
        expect(ctor+0xac, "mov", "rcx, r13")
        expect(scan+0x48, "mov", "edx, 0x810")
        expect(scan+0x4d, "mov", "rsi, rcx")
        require(relative(im, scan+0x50, b"\xff\x15") == 0x64df508, "seed copy")
        expect(ctor+0x16a, "mov", "edx, 0x800")
        require(rel[relative(im, ctor+0x16f, b"\xff\x15")] == 0x160b3a0 and
                rel[relative(im, ctor+0x17f, b"\xff\x15")] == 0x160bcd0, "checksum")
        require(dests(early) == [WRITER, tree, WRITER, tree, UNWIND] and
                dests(late) == [SOME, tree, SOME, tree, UNWIND], "writer versus option")
        expect(late+0x30, "cmp", "qword ptr [rbx + 0x48], 0")
        require(rel[relative(im, late+0x2a, b"\xff\x15")] == SLOTS[DB][0], "DB release")
    expect(WRITER+8, "cmp", "qword ptr [rdi], 0")
    for addr in (SOME, WRITER):
        require(dests(addr)[:3] == [0x14c3950, 0x1533e80, 0x14c4d00], "writer continuation")
    for addr, dest in [(0x38c29c9, CURRENT), (0x38c29e2, 0x38ec5b0), (0x38c29f7, 0x38ec870),
                       (0x457c410, MAP)]:
        expect(addr, "call", hex(dest))
    require(relative(im, 0x38c2a2a, b"\xff\x15") == HUB, "loader final Arc")
    expect(0x457c41b, "lock dec", "qword ptr [rbx + 8]")
    expect(0x457c422, "mov", "esi, 0x40")
    expect(0x457c451, "mov", "esi, 0x40")
    return dict(batch_chain=inventory, fdes=extra, checked=checked)



def verify(many, one):
    im = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    obs, rel = trace(im, md), im.relative()
    selected, db, hub, slow_size, solo = exports(many, one)
    rebuilt, records, bindings = bytearray(), [], {}
    for start, (obj, section) in selected.items():
        name, body, fields = obj.functions[section]
        require(body == obj.data[section], "source extent")
        target, ins = decode(im, md, start)
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        result = compare(body, target, masks) if len(body) == len(target) else None
        refs = []
        if start in DEST:
            require(result and result["relocation_qualified"], f"body {start:#x}")
            for field, (off, kind, add, (sym, key, pos)), dest in zip(
                    fields, obj.edges(section), DEST[start], strict=True):
                require(field == (off, kind, -4) and add == -4 and not pos, "field")
                require(body[off:off+4] == bytes(4) and start+off+4+signed(target, off) == dest,
                        "redirected operand")
                op, = [i for i in ins if i.address+i.size == start+off+4]
                edge = dict(site=op.address, destination=dest, symbol=sym)
                if dest in SLOTS:
                    va, tag = SLOTS[dest]
                    require(kind == 9 and tag in sym and rel[dest] == va and
                            op.disp_size == 4 and "rip" in op.op_str, "GOT")
                    if dest in (DB, HUB):
                        require(sym == (db if dest == DB else hub), "Arc type")
                    edge["resolved"] = va
                else:
                    require(kind == 4 and DIRECT[dest] in sym and op.imm_size == 4 and
                            op.mnemonic in ("call", "jmp"), "direct target")
                    callee = sym.removeprefix(".text.")
                    if dest in selected and start != CURRENT:
                        other, sec = selected[dest]
                        require(other.functions[sec][0] == callee, "nested binding")
                    if start == CURRENT and dest != UNWIND:
                        edge["source_size"] = solo[callee]
                require(bindings.setdefault(dest, sym) == sym, "inconsistent operand role")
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
            require(not result or not result["relocation_qualified"], f"review change {start:#x}")
        records.append(dict(units=1 if start == CURRENT else 16, start=start, end=start+len(target), instructions=len(ins), symbol=name,
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_size=len(body),
                            source_body_sha256=sha(body), comparison=result, relocations=masks,
                            references=refs))
        rebuilt.extend(body)
    require(len(set(bindings[row[5]] for row in ROWS)) == 3, "tree distinctions")
    return dict(target_sha256=SHA256, capstone=cs.__version__, observations=obs,
                hub_drop=dict(target=SLOW, source_size=slow_size, symbol=hub),
                records=records), rebuilt.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("many", type=Path)
    parser.add_argument("one", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.many, args.one)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["source_size"], row["end"]-row["start"],
              (c["raw_equal_bytes"], "raw equal, all byte changes rejected")
              if c and c["relocation_qualified"] else "excluded")
    for path, body in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
