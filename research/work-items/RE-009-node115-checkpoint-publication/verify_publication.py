"""RE-009. Check move preparation and temporary write failures in checkpoint publication."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/("RE-009-node115-"+name)) for name in (
    "restore-height", "current-evm-snapshot", "restore-directory-copy")]
from verify_restore import trace
from verify_copy import trace as runner
from verify_save import (Object, SHA256, at, compare, decode, import_name, load_image,
                         relative, require, sha, signed)

MOVE, FAILURE, WRITE = 0x1502da0, 0x15026e0, 0x15024a0
UNWIND, FREE, DROP = 0x63f0a50, 0x64df4a0, 0x150c590
DEST = {
    MOVE: (0x64e0930, 0x64df508, 0x465a0c, 0x15b0450, 0x64e0a20, FREE, DROP,
           0x15ebba0, 0x446b0f, 0x14ce760, 0x43b857, 0x64df6e8, 0x14cbdd0,
           0x14cca10, FREE, UNWIND),
    FAILURE: (0x14fcb40, 0x15ebba0, 0x64df4b0, 0x43caba, 0x150d950, DROP,
              DROP, UNWIND, 0x64df4c0),
}
SLOTS = {
    0x64e0930: ("fs8metadata", 0x5c9c810), 0x64e0a20: ("3run17", 0x1535fd0),
    FREE: ("_rjem_sdallocx", 0x635de30), 0x64df6e8: ("format_inner", 0x141e3a0),
    0x64df4b0: ("io5error", 0x5ca84b0), 0x64df4c0: ("panic_in_cleanup", 0x1680cab),
}
DIRECT = {UNWIND: "_Unwind_Resume", DROP: "io..error..Error",
          0x15b0450: "shlex5bytes6Quoter4join", 0x14cbdd0: "3msg17",
          0x14cca10: "anyhow5error72", 0x150d950: "10format_err"}
DISPLAY = {0x14fcb40: "6String", 0x15ebba0: "core..fmt..Display", 0x14ce760: "LimitedDisplay"}
LITERALS = {
    0x465a0c: b"mv", 0x446b0f: b"\x03mv \xc0\0", 0x43b857: b"\xc0\0",
    0x43caba: b"\x14write_bytes_to_file \xc0\x02, \xc0\x02: \xc0\0",
}


def inspect(im, md, rel):
    restore, facts = trace(im)
    inventory = dict(restore=restore, runner=runner(im, md, rel))
    ops = {}
    for va in (WRITE, MOVE, FAILURE, 0x1501360, 0x1502f90, 0x14ce760, 0x15020f0):
        code, ins = decode(im, md, va)
        inventory[va] = dict(end=va+len(code), instructions=len(ins), sha256=sha(code))
        ops.update({op.address: op for op in ins})
    for pc, dest in {
            0x15024cf: 0x1501360, 0x150252e: 0x1502f90, 0x150255d: 0x5ca5110,
            0x1502575: FAILURE, 0x15025b3: 0x5cab560, 0x15025c9: 0x5c8e8c0,
            0x15025dc: 0x16815e0, 0x1502603: 0x1500a60, 0x1502625: 0x5c8f4c0,
            0x1502638: 0x1500b90, 0x150264b: MOVE,
            0x1502e49: 0x15b0450, 0x1502e91: 0x1535fd0}.items():
        i = ops[pc]
        require(i.mnemonic == "call" and
                (i.operands[0].imm if i.imm_size else rel[pc+i.size+i.disp]) == dest, hex(pc))
    for pc, template in {
            0x15024e6: b"\x1cfu_write_string_to_file_tmp/\xc0\0", 0x1501442: b"\xc0\x01_\xc0\0",
            0x14ce7c4: b"[...]", 0x1502fb4: b"tmp", 0x1503022: b"\xc0\x01/\xc0\x01/\xc0\0"
    }.items():
        i = ops[pc]
        require(i.mnemonic == "lea" and at(im, pc+i.size+i.disp, len(template)) == template,
                hex(pc))
    for pc, expected in {
            0x1502566: "je 0x150257f", 0x150257a: "jmp 0x1502651", 0x150263d: "jmp 0x1502651",
            0x1502dda: "je 0x1502ebf", 0x1502e35: "mov byte ptr [rsp + 7], 0",
            0x1502e59: "jo 0x1502f5a", 0x1502e81: "mov byte ptr [rsp + 0xf8], 0",
            0x14ce769: "mov qword ptr [rsp + 0x10], 0x2710",
            0x15015b1: "mov edi, 0x5f", 0x15015c5: "cmp r8b, 0x20",
    }.items():
        i = ops[pc]
        require(i.mnemonic+" "+i.op_str == expected, hex(pc))
    return inventory, facts



def label(name):
    return name.removeprefix(".text.").removeprefix("unlikely.")


def sources(directory):
    deps = directory/"deps"
    binary = deps.parent/"publish-checkpoint"
    stem, = [p.name for p in deps.glob("publish_checkpoint-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    funcs, duplicates = {}, set()
    for path in sorted(deps.glob(stem+".*.rcgu.o")):
        if ".publish_checkpoint" not in path.name:
            continue
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (sym, code, _) in obj.functions.items():
            if live.get(sym) == len(code):
                if sym in funcs:
                    old, previous = funcs[sym]
                    if (old.functions[previous] != obj.functions[sec] or
                            list(old.edges(previous)) != list(obj.edges(sec))):
                        duplicates.add(sym)
                funcs[sym] = obj, sec
    for sym in duplicates:
        del funcs[sym]

    root, = [s for s in funcs if "18publish_checkpoint5write17" in s]
    obj, sec = funcs[root]
    names = {}
    for _, kind, addend, (name, _, _) in obj.edges(sec):
        sym = label(name)
        for address, tag in ((MOVE, "18publish_checkpoint2mv17"),
                             (FAILURE, "18publish_checkpoint5write28")):
            if tag in sym:
                require(kind == 4 and addend == -4 and address not in names, "writer edge")
                names[address] = sym
    require(set(names) == set(DEST), "writer calls")
    return names, funcs, root


def metadata(im, obj, key, pos, dest):
    want = LITERALS[dest]
    require(at(im, dest, len(want)) == obj.data[key][pos:pos+len(want)] == want, "literal")
    return dict(data_hex=want.hex())


def snapshot(im, md, funcs, symbol, address):
    obj, sec = funcs[symbol]
    _, source, fields = obj.functions[sec]
    target, _ = decode(im, md, address)
    offsets = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
    return dict(symbol=symbol, source_hex=source.hex(), target_hex=target.hex(), relocations=offsets,
                comparison=compare(source, target, offsets) if len(source) == len(target) else None)


def verify(directory):
    im = load_image()
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    inventory, facts = inspect(im, md, rel)
    require(import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    names, funcs, root = sources(directory)
    records, rebuilt, children = [], bytearray(), {WRITE: snapshot(im, md, funcs, root, WRITE)}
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
            else:
                require(op.disp_size == 4 and "rip" in op.op_str, "RIP field")
                if dest in SLOTS:
                    tag, addr = SLOTS[dest]
                    require(kind == 9 and not pos and tag in sym and rel[dest] == addr, "GOT")
                    edge["resolved"] = addr
                elif dest == 0x64df508:
                    require(kind == 9 and not pos and import_name(im, dest) == sym == "memcpy", "copy")
                elif dest in DISPLAY:
                    require(kind == 2 and not pos and DISPLAY[dest] in sym, "display")
                else:
                    require(kind == 2, "data")
                    edge.update(metadata(im, obj, key, pos, dest))
            refs.append(edge)
            # Preserve separate comparisons for mapped helpers wherever their
            # saved objects are available. No recursive identity assumption.
            va = edge.get("resolved", dest)
            callee = label(sym)
            if callee in funcs and va not in names and va not in children:
                children[va] = snapshot(im, md, funcs, callee, va)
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
    for path, body in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
