"""RE-009. Bind the save, exact selector and cleanup on the mode-zero EVM path."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / ("RE-009-node115-" + name))
                for name in ("owned-evm-restore", "current-evm-snapshot")]
from verify_restore_chain import trace
from verify_save import (Object, SHA256, at, compare, decode, import_name, inspect,
                         load_image, relative, require, sha, signed, stable)

EXACT, ITER, DROP, OWNER = 0x3915d30, 0x3d65110, 0x38f5e80, 0x38fe5f0
FREE, UNWIND, CLEAN = 0x64df4a0, 0x63f0a50, 0x64df4c0
MESSAGE, TABLE, RESULT, OPTION = 0x7a1618, 0x646eaf8, 0x646ec68, 0x646ec80
DEST = {
    EXACT: (0x64e61d0, 0x4468e30, FREE, FREE, FREE, 0x38b3830, 0x44681e0, 0x38b3ad0,
            0x64e9528, FREE, FREE, MESSAGE, TABLE, RESULT, 0x64df6a0, OPTION, 0x64df830,
            FREE, ITER, FREE, OWNER, UNWIND, CLEAN, CLEAN),
    ITER: (FREE, FREE), DROP: (),
}
SLOTS = {
    FREE: ("_rjem_sdallocx", 0x635de30), CLEAN: ("panic_in_cleanup", 0x1680cab),
    0x64e61d0: ("7Current4save17", 0x38c2e00), 0x64e9528: ("7Current4load17", 0x38c2690),
    0x64df6a0: ("result13unwrap_failed", 0x1680c30), 0x64df830: ("option13unwrap_failed", 0x1680c10),
}
DIRECT = {
    0x4468e30: "4scan17", 0x38b3830: "11destination7prepare17", 0x44681e0: "7restore17",
    0x38b3ad0: "8into_hub17", ITER: "alloc..vec..into_iter..IntoIter",
    OWNER: "owned..OwnedHome", UNWIND: "_Unwind_Resume",
}


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"restore-exact"
    stem, = [p.name for p in deps.glob("restore_exact-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    funcs = {}
    for path in sorted(deps.glob(stem+".restore_exact.*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (name, code, _) in obj.functions.items():
            if live.get(name) == len(code):
                funcs.setdefault(name, []).append((obj, sec))
    root, = [k for k in funcs if "13restore_exact5exact17" in k]
    (obj, sec), = funcs[root]
    fields = {o: (sym, key) for o, _, _, (sym, key, _) in obj.edges(sec)}
    table = fields[549][1]
    drop, debug = obj.edges(table)
    require(drop[:3] == (0, 1, 0) and not drop[3][2] and "drop_in_place" in drop[3][0] and
            "anyhow..Error" in drop[3][0], "error drop")
    require(debug[:3] == (24, 1, 0) and not debug[3][2] and "Debug" in debug[3][0]
            and "anyhow..Error" in debug[3][0], "error debug")
    selected = {EXACT: (obj, sec)}
    for va, name in [(ITER, fields[664][0]), (DROP, drop[3][0])]:
        selected[va], = funcs[name.removeprefix(".text.")]
    return selected, live


def caller(im, md, rel):
    require([key for key in rel if rel[key] == EXACT] == [0x64e95a0], "dispatch slot")
    text = im.named[".text"]
    base = text["address"]
    raw = at(im, base, text["size"])
    sites = [base+m.start() for m in re.finditer(rb"\xff[\x15\x25]", raw)
             if base+m.end()+4+signed(raw, m.end()) == 0x64e95a0]
    require(sites == [0x518d164] and relative(im, sites[0], b"\xff\x15") == 0x64e95a0, "caller")
    body, ops = decode(im, md, 0x518d140)
    facts = {i.address: i.mnemonic+" "+i.op_str for i in ops}
    require(facts[0x518d15f] == "lea rdi, [rsp + 0x38]" and
            facts[0x518d207] == "lea rsi, [rsp + 0x38]" and facts[0x518d20c] == "mov edx, 0x1b20"
            and import_name(im, relative(im, 0x518d214, b"\xff\x15")) == "memcpy", "output")
    return dict(site=sites[0], slot=0x64e95a0, start=0x518d140, size=len(body), sha256=sha(body))


def datum(im, rel, obj, key, dest):
    raw = obj.data[key]
    if dest == MESSAGE:
        literal = b"called `Result::unwrap()` on an `Err` value"
        require(at(im, dest, len(literal)) == literal == raw, "result message")
        return dict(literal=literal.hex())
    if dest == TABLE:
        require(raw == at(im, TABLE, 32) and rel[TABLE] == DROP and rel[TABLE+24] == 0x1457040,
                "anyhow table")
        return dict(drop=DROP, debug=rel[TABLE+24])
    loc = im.location(dest, rel)
    require(loc == ("l1/src/evm/evm_db.rs", {RESULT: 91, OPTION: 94}[dest], 14), "target location")
    (off, kind, add, (_, string, pos)), = obj.edges(key)
    length, row, col = struct.unpack_from("<QII", raw, 8)
    require((off, kind) == (0, 1) and obj.data[string][pos+add:pos+add+length] == b"probe.rs",
            "probe location")
    code = (HERE/"probe.rs").read_text().splitlines()
    require(code[row-1][col-1:].startswith("unwrap()") and
            ("scan(" if dest == RESULT else ".find(") in code[row-2], "unwrap kind")
    return dict(target_location=loc, source_location=("probe.rs", row, col))


def verify(directory):
    im = load_image()
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    inventory, facts = trace(im)
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    exports, live = sources(directory)
    rebuilt, records = bytearray(), []
    for start, (obj, section) in exports.items():
        name, body, fields = obj.functions[section]
        require(obj.data[section] == body, "source extent")
        target, ins = decode(im, md, start)
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        result, refs = compare(body, target, masks), []
        require(result["relocation_qualified"], f"body {start:#x}")
        for field, (off, kind, add, (sym, key, pos)), dest in zip(
                fields, obj.edges(section), DEST[start], strict=True):
            require(field == (off, kind, -4) and add == -4 and not pos, "field")
            require(body[off:off+4] == bytes(4) and start+off+4+signed(target, off) == dest,
                    "redirected operand")
            op, = [i for i in ins if i.address+i.size == start+off+4]
            edge = dict(site=op.address, destination=dest, symbol=stable(sym))
            if dest in DIRECT:
                require(kind == 4 and op.mnemonic == "call" and op.imm_size == 4 and
                        DIRECT[dest] in sym, "direct call")
            else:
                require(op.disp_size == 4 and "rip" in op.op_str, "RIP field")
                if dest in SLOTS:
                    tag, addr = SLOTS[dest]
                    require(kind == 9 and tag in sym and rel[dest] == addr, "GOT")
                    edge["resolved"] = addr
                else:
                    require(kind == 2 and op.mnemonic == "lea", "data")
                    edge.update(datum(im, rel, obj, key, dest))
            if dest in DIRECT and dest != UNWIND or dest in (0x64e61d0, 0x64e9528):
                va = edge.get("resolved", dest)
                edge["target_size"] = im.exact_fde(va)[1]-va
                edge["source_size"] = live[sym.removeprefix(".text.")]
            refs.append(edge)
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            covered = [(o, dest) for (o, _, _), dest in zip(fields, DEST[start]) if o <= i < o+4]
            require(compare(body, bad, masks)["relocation_qualified"] == bool(covered), "mask")
            if covered:
                (off, expected), = covered
                require(start+off+4+signed(bad, off) != expected, "redirect")
        records.append(dict(start=start, end=start+len(target), instructions=len(ins), symbol=stable(name),
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_size=len(body),
                            source_body_sha256=sha(body), comparison=result, relocations=masks,
                            references=refs))
        rebuilt.extend(body)
    return dict(target_sha256=SHA256, capstone=cs.__version__, inventory=inventory,
                observations=facts, caller=caller(im, md, rel), save=inspect(im, md),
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
    for path, body in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
