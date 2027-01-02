"""RE-009. Bind the one-item shard fold and both failed allocation drops to node #115."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / n) for n in
                ("RE-009-node115-owned-native-open", "RE-009-node115-db-hub-ownership")]
import verify_hub
import verify_open
from verify_properties import (Object, SHA256, at, caption, compare, import_name, load_image,
                               relative, require, sha, signed)

EVM, CORE = 0x37befd0, 0x543e5b0
EVM_DROP, CORE_DROP = 0x38fbf60, 0x563bed0
NEW = {EVM, EVM_DROP, CORE_DROP, 0x5b21a70, 0x5b09f60}
DIRECT = {
    0x4524660: "OwnedHome", 0x57c6530: "OwnedHome",
    EVM_DROP: "OwnedDatabase", CORE_DROP: "OwnedDatabase",
    0x5c40c00: "5clear", 0x38f8cd0: "4drop17", 0x52474b0: "4drop17",
    0x3d92480: "OptionsMustOutliveDB", 0x5b21a70: "OptionsMustOutliveDB",
    0x38fe120: "vec..Vec", 0x5640d20: "vec..Vec",
    0x5b09f60: "BlockBasedOptions", 0x3d81c20: "BlockBasedOptions",
    0x51df460: "dying_next", 0x63f0a50: "_Unwind_Resume",
}
# Address order matters. A redirect to the sibling specialization can
# preserve a Rust symbol stem and every unmasked machine instruction.
FREE, PANIC, UNWIND = 0x64df4a0, 0x64df4c0, 0x63f0a50
CLOSE, OWNER = 0x64e20f8, 0x64e2100
EXPECTED = {0x52474b0: (0x51df460, 0x64e20a0, FREE, 0x51df460)}
for loop, opening, drop, families, options, block, vector in (
    (EVM, 0x4524660, EVM_DROP, 0x38f8cd0, 0x3d92480, 0x3d81c20, 0x38fe120),
    (CORE, 0x57c6530, CORE_DROP, 0x52474b0, 0x5b21a70, 0x5b09f60, 0x5640d20),
):
    EXPECTED[loop] = (opening, 0x64df480, 0x64df490, UNWIND, drop, UNWIND, PANIC)
    EXPECTED[drop] = (0x5c40c00, CLOSE, families, FREE, options, FREE, OWNER,
                      CLOSE, families, FREE, vector, PANIC, options, FREE, OWNER,
                      UNWIND, PANIC, PANIC)
    EXPECTED[options] = (0x64e2128, 0x64e2120, 0x64e2120, 0x64e2120, block, UNWIND, PANIC)
    EXPECTED[block] = (0x64e2120,)
    EXPECTED[vector] = (options, FREE, options, FREE, UNWIND, PANIC)

FACTS = {
    0x38b3b94: "mov byte ptr [rsp + 0x88], 2",
    0x38b3b9c: "mov edi, 0x10",
    0x38b3bdf: "lea rdi, [rsp + 0x78]",
    0x38b3be9: "call 0x37befd0",
    0x37befde: "movzx ebx, byte ptr [rdi + 0x10]",
    0x37befe9: "cmp bl, 3",
    0x37befec: "je 0x37bf0cf",
    0x37bf00c: "call 0x4524660",
    0x37bf06e: "mov edi, 0x68",
    0x37bf0bf: "shl rcx, 4",
    0x37bf0c3: "mov byte ptr [r12 + rcx], bl",
    0x37bf0c7: "mov qword ptr [r12 + rcx + 8], rax",
    0x37bf0cf: "mov qword ptr [r14], r15",
    0x37bf109: "call 0x38fbf60",
    0x4e33feb: "mov qword ptr [rsp + 0x38], 0",
    0x4e33ff4: "mov qword ptr [rsp + 0x40], 2",
    0x4e33ffd: "mov word ptr [rsp + 0x48], 0x100",
    0x4e3401d: "call 0x5165970",
    0x5165983: "call 0x5b77f30",
    0x5b77fcf: "call 0x543e5b0",
    0x543e63e: "call 0x57c6530",
    0x543e758: "call 0x563bed0",
}


def objects(directory, binary):
    deps = directory / "release/deps"
    name = binary.replace("-", "_")
    stem, = [p.name for p in sorted(deps.glob(name+"-*")) if p.samefile(deps.parent/binary)]
    files = list(sorted(deps.glob(stem+"."+name+".*.o")))
    if binary == "native-hub-fold":
        files += list(sorted(deps.glob("*-"+stem.split("-")[-1]+".node115_rocksdb_checkpoint-*.o")))
    live = {l.split()[-1] for l in subprocess.check_output(
        ["nm", "--defined-only", deps.parent/binary], text=True).splitlines() if l.split()}
    exports = {}
    for path in sorted(files):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (label, _, _) in obj.functions.items():
            exports[label] = obj, sec
        for label, sec, pos in obj.labels:
            if sec in obj.functions and not pos and label != sec:
                exports[label] = obj, sec
    return exports, live


def body(source):
    return source[0].functions[source[1]]


def rebuild(image, directory):
    slots = image.relative()
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    verify_hub.validate(image)
    verify_open.inspect(image, slots, decoder)
    require(import_name(image, relative(image, 0x63f0a50, b"\xff\x25"), True)
            == "_Unwind_Resume", "unwind PLT")
    starts = (0x38b3ad0, 0x4e33ef0, 0x5165970, 0x5b77f30, EVM, CORE,
              *[a for a in DIRECT if a != 0x63f0a50])
    inventory, insns = [], {}
    for va in sorted(set(starts)):
        _, end = image.exact_fde(va)
        code = at(image, va, end-va)
        ins = list(decoder.disasm(code, va))
        require(sum(i.size for i in ins) == len(code), "incomplete FDE")
        insns.update((i.address, i) for i in ins)
        inventory.append(dict(start=va, end=end, instructions=len(ins), sha256=sha(code)))
    controls = 0
    for site, expected in FACTS.items():
        ins = insns[site]
        require(ins.mnemonic+" "+ins.op_str == expected, f"field {site:#x}")
        for j in range(ins.size):
            change = bytearray(ins.bytes)
            change[j] ^= 1
            other = next(decoder.disasm(bytes(change), site), None)
            if other and other.mnemonic+" "+other.op_str == expected:
                continue
            controls += 1

    rows, raw, seen = [], bytearray(), set()
    redirects = 0
    for binary in ("local-hub-fold", "native-hub-fold"):
        exports, live = objects(directory, binary)

        def child(src, tag):
            obj, sec = src
            children = set()
            for _, kind, add, (label, key, pos) in obj.edges(sec):
                if tag not in label or kind not in (4, 9):
                    continue
                require(add == -4 and not pos, "child offset")
                children.add((obj, key) if key in obj.functions else exports[label])
            result, = children
            return result

        def record(va, src, role, matched):
            nonlocal controls, redirects
            obj, sec = src
            label, code, rels = body(src)
            _, end = image.exact_fde(va)
            target = at(image, va, end-va)
            masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
            result = compare(code, target, masks) if len(code) == len(target) else None
            bindings = []
            if matched:
                require(result and result["relocation_qualified"], f"lost match {va:#x}")
                require(not compare(bytes([code[0]^1])+code[1:], target, masks)["relocation_qualified"],
                        "entry mutation")
                controls += 1
                operands = {i.address-va+o for site, i in insns.items() if va <= site < end
                            for o, n in ((i.disp_offset, i.disp_size), (i.imm_offset, i.imm_size)) if n == 4}
                def destinations(data):
                    return tuple(va + off + 4 + signed(data, off) for off, _, _ in rels)

                require(destinations(target) == EXPECTED[va], f"target operands {va:#x}")
                for off, kind, add, (symbol, _, pos) in obj.edges(sec):
                    require(off in operands and kind in (4, 9) and add == -4 and not pos, "operand")
                    addr = va + off + 4 + signed(target, off)
                    ref = dict(offset=off, symbol=caption(symbol), address=addr)
                    if kind == 4:
                        require(DIRECT[addr] in symbol, f"direct {addr:#x}")
                    else:
                        dest, hint = verify_open.SLOTS[addr]
                        require(slots[addr] == dest and hint in symbol, f"slot {addr:#x}")
                        ref["callee"] = dest
                    bindings.append(ref)
                    altered = bytearray(target)
                    altered[off] ^= 1
                    require(compare(code, altered, masks)["relocation_qualified"] and
                            destinations(altered) != EXPECTED[va], "masked redirect")
                    redirects += 1
                require(len(bindings) == len(masks), "unbound field")
                seen.add(va)
            else:
                require(result is None, f"reassess projection {va:#x}")
            print(binary, hex(va), role, len(code), len(target),
                  result["raw_equal_bytes"] if result else "different size")
            rows.append(dict(binary=binary, role=role, start=va, end=end, symbol=caption(label),
                             source_offset=len(raw), source_size=len(code), source_body_sha256=sha(code),
                             target_body_sha256=sha(target), target_hex=target.hex(),
                             relocations=masks, bindings=bindings, comparison=result))
            raw.extend(code)

        roots = {src for label, src in exports.items() if label in live and "8into_hub17" in label}
        require(len(roots) == 2, "two hub specializations")
        for hub in sorted(roots, key=lambda r: len(body(r)[1])):
            collect = child(hub, "9from_iter")
            core = any("SpecFromIter" in label for _, _, _, (label, _, _) in
                       collect[0].edges(collect[1]))
            vec = child(collect, "SpecFromIter") if core else collect
            fold = child(vec, "4fold17")
            opening = child(fold, "4open17")
            drop = child(fold, "ArcInner")
            require("OwnedDatabase" in body(drop)[0] and "OwnedHome" in body(opening)[0], "fold types")
            local = binary == "local-hub-fold"
            record(0x4e33ef0 if core else 0x38b3ad0, hub, "hub", False)
            if core:
                record(0x5165970, collect, "core collection", False)
            record(CORE if core else EVM, fold, "fold", local)
            record(0x57c6530 if core else 0x4524660, opening, "open", False)
            record(CORE_DROP if core else EVM_DROP, drop, "ArcInner", not local)
            if local:
                continue
            options = child(drop, "62drop_in_place")
            record(0x5b21a70 if core else 0x3d92480, options, "options", True)
            record(0x5b09f60 if core else 0x3d81c20, child(options, "drop_in_place"),
                   "optional block options", True)
            record(0x5640d20 if core else 0x38fe120, child(drop, "vec..Vec"), "options vector", True)
            record(0x52474b0 if core else 0x38f8cd0, child(drop, "4drop17"), "families", core)

    require(seen == set(EXPECTED) and NEW <= seen, "coverage")
    print(redirects, "redirects passed masking and failed destination checks")
    print(len(inventory), "complete FDEs,", controls, "changed instructions or entries rejected")
    windows = [dict(start=row["start"], end=row["end"]) for row in rows
               if row["comparison"] and row["start"] in NEW]
    require(len(windows) == len(NEW), "duplicate claims")
    return dict(target_sha256=SHA256, inventory=inventory, records=rows, windows=windows), raw.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    result, raw = rebuild(load_image(), args.directory)
    for name, text in [("records.json", json.dumps(result, indent=2)+"\n"), ("rebuilt.hex", raw)]:
        path = HERE/name
        if args.write:
            path.write_text(text)
        require(path.read_text() == text, name)
