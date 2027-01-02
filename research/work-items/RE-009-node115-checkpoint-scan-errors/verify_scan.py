"""RE-009. Verify the #115 checkpoint scan, its diagnostics and exact selector."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-checkpoint-home-selection"))
from verify_selection import (Object, SHA256, at, compare, import_name, load_image,
                              relative, require, sha, signed, validate)

EXACT, SCAN = 0x4468c20, 0x4468e30
OPERANDS = {
    0x16: 0x64f01d8, 0x32: SCAN, 0x4a: 0x64f01d8,
    0x88: 0x64df4a0, 0x10e: 0x64df4a0, 0x151: 0x64df4a0,
    0x16a: 0x64f01c0, 0x17d: 0x64f01d8, 0x184: 0x63fe250, 0x18b: 0x63fe278,
    0x19e: 0x64df9f0, 0x1b0: 0x64f01c0, 0x1c5: 0x64f01d8, 0x1cc: 0x63fe250,
    0x1d3: 0x63fe278, 0x1e1: 0x64df9f0, 0x1fc: 0x63f0a50, 0x202: 0x64df4c0,
}
CALLERS = [0x38c42bb, 0x38c5217, 0x38c5908, 0x3915d6d, 0x4468c51]
LITERALS = {
    0x433a07: b"\x24checkpoint outer dir does not exist \xc0\0",
    0x435937: b"\x18no checkpoints to load: \xc0\0",
    0x436987: b"+unable to load any current checkpoint from \xc0\x01 \xc0\0",
    0x46eadb: b"{[", 0x46e84c: b"}", 0x46e84e: b"]",
}
GOT = {
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df9f0: (0x5c87d50, "Once4call"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
    0x64df700: (0x1689750, "Debug3fmt"),
    0x64e12a0: (0x1681990, "memrchr"),
    0x64df570: (0x16817e0, "slice_index_fail"),
    0x64e00b8: (0x5c8afb0, "Backtrace7capture"),
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df490: (0x141e251, "handle_alloc_error"),
    0x64dfa40: (0x167e150, "DebugList"),
}


ERROR_TABLE = [(0x3f46c90, "object_drop"), (0x4302f70, "object_ref"),
               (0x4302ff0, "object_boxed"), (0x4303060, "object_downcast"),
               (0x3f46d80, "object_drop_front"), (0x4302fb0, "no_backtrace")]

# The slot at +0x28 points to the Display supertrait table.
ERROR_TRAITS = {
    0x6484278: (0x4302f70, (0x4232420, 0x44e7ee0, 0x44e86d0, 0x6484258, 0x42345a0,
                           0x4234650, 0x4234530, 0x44e5aa0, 0x42345c0)),
    0x64845c0: (0x4302ff0, (0x4230e90, 0x3f46e70, 0x3f46e90, 0x64845a0, 0x3f46e80,
                           0x42345f0, 0x4234520, 0x3f46bc0, 0x42345d0)),
}


def error_trait(image, owner, sec, va, dest):
    accessor, addresses = ERROR_TRAITS[dest]
    require(va == accessor and owner.data[sec] == at(image, dest, 88), "error table layout")
    names = ["drop_in_place", "Debug", "Display", "anon.",
             "cause" if dest == 0x6484278 else "source", "type_id", "description", "cause", "provide"]
    offsets = (0, 24, 32, 40, 48, 56, 64, 72, 80)
    rel = image.relative()
    slots = []
    for (pos, kind, add, ref), offset, addr, tag in zip(
            owner.edges(sec), offsets, addresses, names, strict=True):
        require((pos, kind, add) == (offset, 1, 0) and ref[2] == 0 and tag in ref[0]
                and rel[dest+pos] == addr, "error trait binding")
        slots.append((offset, addr, tag))
    return slots


def verify_target(image):
    validate(image)
    rel = image.relative()
    for slot, (dest, _) in GOT.items():
        require(rel[slot] == dest, "indirect callee")
    require(import_name(image, relative(image, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "unwind import")
    for va, raw in LITERALS.items():
        require(at(image, va, len(raw)) == raw, "diagnostic bytes")
    for slot, dest in [(0x64821b8, 0x44dbc00), (0x6482258, 0x44dbb60),
                       (0x64e1208, 0x15623e0), (0x64e5fa0, 0x43bbe20), (0x64e2180, 0x16a0650),
                       (0x63fe268, 0x1568980), (0x63fe270, 0x155fd80), (0x64f01c0, 0x1568de0)]:
        require(rel[slot] == dest, "vtable, static or helper")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    ins = {}
    bodies = {}
    for base in [EXACT, SCAN, 0x44e56d0, 0x43030c0, 0x4303220, 0x4230e90,
                 0x457dcf0, 0x41c6d50, 0x3d9ea90, 0x3d9e9c0, 0x44dbc00,
                 0x44dbb60, *(addr for addr, _ in ERROR_TABLE),
                 *(image.fde(site)[0] for site in CALLERS[:-1])]:
        _, end = image.exact_fde(base)
        data = at(image, base, end-base)
        decoded = list(decoder.disasm(data, base))
        require(sum(i.size for i in decoded) == len(data), "incomplete caller or formatter")
        bodies[hex(base)] = dict(end=end, sha256=sha(data), instructions=len(decoded))
        ins.update({i.address: i.mnemonic+" "+i.op_str for i in decoded})
    require(import_name(image, 0x64df9f8) == "bcmp", "path split import")
    require(relative(image, 0x44e57ed, b"\xe8") == 0x44e56d0 and
            relative(image, 0x4303101, b"\xe8") == 0x4303220 and
            relative(image, 0x43032b4, b"\xe8") == 0x4230e90, "split recursion and error calls")
    for site in CALLERS:
        require(ins[site] == "call 0x4468e30", "scan caller")
    for site, dest in [(0x4468fa4, 0x391def0), (0x446916b, 0x44e56d0),
                       (0x457dd75, 0x41c6d50), (0x41c6df7, 0x44dbc00),
                       (0x41c6e64, 0x44dbc00), (0x4468f24, 0x43030c0),
                       (0x44696e3, 0x43030c0), (0x4469535, 0x43030c0)]:
        require(ins[site] == f"call {dest:#x}", "direct helper")
    for site, dest in [(0x4468ecf, 0x43cd590), (0x4468edb, 0x433a07), (0x446968e, 0x457dcf0),
                       (0x446969a, 0x435937), (0x44694bd, 0x3d9ea90), (0x44694ce, 0x3d9e9c0),
                       (0x44694da, 0x436987), (0x4468ef6, 0x41ca900), (0x44696b5, 0x41ca900),
                       (0x4469501, 0x41ca900)]:
        require(relative(image, site, b"\x48\x8d\x05") == dest, "format operand")
    for site, dest in [(0x4468ff1, 0x64e1208), (0x4469389, 0x64e5fa0), (0x44693be, 0x64e2180)]:
        require(relative(image, site, b"\xff\x15") == dest, "height/row operand")
    for site, dest in [(0x457dd04, 0x46eadb), (0x457dd8e, 0x46e84c),
                       (0x3d9e9e4, 0x46eadc), (0x3d9ea6c, 0x46e84e),
                       (0x3d9eab4, 0x46eadc), (0x3d9eb3c, 0x46e84e)]:
        require(relative(image, site, b"\x48\x8d\x35") == dest, "list delimiters")
    for site, dest in [(0x3d9ea0c, 0x6482240), (0x3d9eae1, 0x64821a0)]:
        require(relative(image, site, b"\x48\x8d\x1d") == dest, "element vtable")
    for site in [0x44dbb71, 0x44dbc0e]:
        require(relative(image, site, b"\xff\x25") == 0x64df700, "string debug")
    selected = {
        0x4469002: "je 0x4469682", 0x4469068: "add rdx, 0x18",
        0x44690dd: "shl rcx, 5", 0x44690ef: "mov qword ptr [rax + rcx + 0x18], r13",
        0x4469110: "add rbx, 0x18", 0x4469195: "cmp sil, 0x2b", 0x4469199: "sete cl",
        0x446921f: "jo 0x4469110", 0x446923b: "ja 0x4469110", 0x4469248: "jmp 0x4469110",
        0x4469329: "je 0x4469394", 0x44693c9: "mov qword ptr [rax + r14*8], rbx",
        0x4469463: "cmp qword ptr [rsp + 0x78], 0", 0x4469471: "je 0x44694b0",
        0x4469486: "mov qword ptr [r12 + 0x10], rax", 0x4469490: "movups xmmword ptr [r12], xmm0",
        0x44694b0: "lea rax, [rsp + 0x90]", 0x44694c9: "mov qword ptr [rsp + 0x30], r15",
        0x4469682: "lea rax, [rsp + 0xa8]", 0x3d9ea35: "add r12, 8",
        0x3d9eb05: "add r12, 0x18", 0x4468cca: "cmp qword ptr [rbp - 8], r12",
    }
    for va, expected in selected.items():
        require(ins[va] == expected, f"{va:#x}: {ins[va]}")
    return bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    bodies = verify_target(image)
    print(SHA256, "Capstone", cs.__version__, len(bodies), "complete decodes")
    report, raw = rebuild(image, args.deps)
    report["decoded"] = bodies
    for row in report["records"]:
        result = row["comparison"]
        print(hex(row["start"]), row["role"], row["source_size"], row["end"]-row["start"],
              (result["raw_equal_bytes"], result["relocation_qualified"]) if result else "extent differs")
    for name, content in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", raw)]:
        path = HERE / name
        if args.write:
            path.write_text(content)
        require(content == path.read_text(), name)


def rebuild(image, deps):
    binary = deps.parent / "checkpoint-scan"
    stem, = [p.name for p in sorted(deps.glob("checkpoint_scan-*")) if p.samefile(binary)]
    live = {line.split()[-1] for line in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if line.split()}
    symbols = {}
    for file in sorted(deps.glob(stem+".*.o")):
        data = file.read_bytes()
        if data.startswith(b"\x7fELF"):
            obj = Object(data)
            for label, section, pos in obj.labels:
                if section and not pos and label != section and label:
                    symbols[label] = obj, section

    def resolve(owner, ref):
        label, section, pos = ref
        require(pos == 0, "interior reference")
        return (owner, section) if section else symbols[label]

    exact, = {src for name, src in symbols.items() if "checkpoint_scan5exact17" in name and name in live}
    obj, key = exact
    refs = list(obj.edges(key))
    require([o for o, *_ in refs] == list(OPERANDS), "exact operands")
    index = resolve(obj, refs[1][-1])
    sources = {EXACT: (*exact, "exact"), SCAN: (*index, "scan")}
    parent, body = index
    vectors = [resolve(parent, ref) for _, _, _, ref in parent.edges(body)
               if "alloc..vec..Vec" in ref[0] and "Debug" in ref[0]]
    require(len(vectors) == 2, "diagnostic arguments")
    for (owner, section), va, elem, field in zip(
            vectors, [0x3d9ea90, 0x3d9e9c0], [0x44dbc00, 0x44dbb60], [0x54, 0x4f]):
        sources[va] = (owner, section, "debug vector")
        table, = [resolve(owner, ref) for n, _, _, ref in owner.edges(section) if n == field]
        ob, sec = table
        require(ob.data[sec][:24] == at(image, 0x64821a0 if field == 0x54 else 0x6482240, 24),
                "reference vtable shape")
        func, = [resolve(ob, ref) for off, k, a, ref in ob.edges(sec) if (off, k, a) == (24, 1, 0)]
        sources[elem] = (*func, "debug element")
    for ref in (ref for _, _, _, ref in parent.edges(body) if "BTreeSet" in ref[0] and "Debug" in ref[0]):
        sources[0x457dcf0] = (*resolve(parent, ref), "directory set")
    require(0x457dcf0 in sources, "tree set callback")

    def child(source, offset, fragment, mode=4):
        obj, sec = source[:2]
        ref, = [ref for n, k, a, ref in obj.edges(sec) if (n, k, a) == (offset, mode, -4)]
        require(fragment in ref[0], fragment)
        return resolve(obj, ref)

    sources[0x44e56d0] = (*child(index, 0x324, "9next_back17"), "path split")
    errors = {child(index, off, "3msg17") for off in (0xd0, 0x715, 0x7d5)}
    message, = errors
    sources[0x43030c0] = (*message, "error message")
    construct = child(message, 0x42, "9construct17")
    sources[0x4303220] = (*construct, "error construction")
    sources[0x4230e90] = (*child(construct, 0x95, "drop_in_place"), "message drop")
    ob, sec = child(construct, 8, "anon.", 2)
    require(len(ob.data[sec]) == 48, "error vtable width")
    for i, ((o, k, a, ref), (addr, fragment)) in enumerate(zip(ob.edges(sec), ERROR_TABLE, strict=True)):
        require((o, k, a) == (8*i, 1, 0) and fragment in ref[0] and
                image.relative()[0x6484648+o] == addr, "error vtable binding")
        sources[addr] = (*resolve(ob, ref), fragment)
    rows, raw = [], bytearray()
    count = 0
    for va, (owner, section, role) in sources.items():
        name, code, rels = owner.functions[section]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        edges = []
        if va in (EXACT, 0x44dbb60, 0x44dbc00, 0x3d9ea90, 0x3d9e9c0, 0x44e56d0,
                  0x43030c0, 0x4303220, 0x4302f70, 0x4302ff0, 0x4303060, 0x4302fb0):
            require(result and result["relocation_qualified"], f"mismatch {va:#x}")
            for off, kind, add, (label, sec, pos) in owner.edges(section):
                dest = va+off+4+signed(target, off)
                edge = dict(offset=off, destination=dest, symbol=re.sub(
                    r"(anon\.)[0-9a-f]{32}\.", r"\1", re.sub(r"\.llvm\.\d+$", "", label)))
                edges.append(edge)
                if va == EXACT:
                    require(dest == OPERANDS[off], "selector destination")
                require(pos == 0 and add == (20 if dest == 0x64f01d8 else -4), "addend")
                if kind == 9 and dest == 0x64df9f8:
                    require(label == "bcmp", "split import")
                elif kind == 9:
                    callee, tag = GOT[dest]
                    require(tag in label, "GOT callee")
                    edge["resolved"] = callee
                elif kind == 4:
                    require({SCAN: "checkpoint_scan4scan17", 0x63f0a50: "_Unwind_Resume",
                             0x4303220: "9construct17", 0x4230e90: "drop_in_place"}[dest] in label,
                            "direct caller")
                elif kind == 2:
                    if dest in (0x64f01c0, 0x64f01d8):
                        require("BUILD_MODE" in label and len(owner.data[sec]) == 32, "static field")
                    elif dest in ERROR_TRAITS:
                        edge["slots"] = error_trait(image, owner, sec, va, dest)
                    elif dest == 0x454c30:
                        require(va == 0x4303060 and owner.data[sec][pos:pos+16] ==
                                at(image, dest, 16), "message type id")
                        edge["type_id"] = at(image, dest, 16).hex()
                    elif dest == 0x6484648:
                        require(va == 0x4303220 and off == 8, "message vtable")
                        edge["slots"] = ERROR_TABLE
                    elif dest == 0x6487ff0:
                        loc = image.location(dest, image.relative())
                        require(va == 0x44e56d0 and loc == ("library/core/src/str/pattern.rs", 521, 55)
                                and owner.data[sec][8:] == at(image, dest+8, 16), "split location")
                        ptr, = list(owner.edges(sec))
                        _, data, start = ptr[-1]
                        require(loc[0].encode() in owner.data[data][start+ptr[2]:][:100], "split file")
                        edge["location"] = loc
                    elif dest == 0x63fe250:
                        require(owner.data[sec] == at(image, dest, 40) and
                                [e[0] for e in owner.edges(sec)] == [24, 32], "Once vtable")
                    elif dest == 0x63fe278:
                        require(owner.data[sec][8:] == at(image, dest+8, 16) and
                                image.location(dest, image.relative()) ==
                                ("library/std/src/sync/once.rs", 219, 20), "Once location")
                        ptr, = list(owner.edges(sec))
                        _, data, start = ptr[-1]
                        require(b"library/std/src/sync/once.rs" in owner.data[data][start+ptr[2]:][:76],
                                "Once path")
                    else:
                        require(dest in (0x64821a0, 0x6482240, 0x46eadc, 0x46e84e), "list data")
                else:
                    raise ValueError("unexpected relocation")
            for i in range(len(target)):
                changed = bytearray(target)
                changed[i] ^= 1
                match = compare(code, changed, masks)["relocation_qualified"]
                bound = all(va+edge["offset"]+4+signed(changed, edge["offset"]) == edge["destination"]
                            for edge in edges)
                require(not (match and bound), "unexpected equality after mutation")
                count += 1
        rows.append(dict(start=va, end=end, role=role, symbol=re.sub(r"\.llvm\.\d+$", "", name), source_offset=len(raw),
                         target_body_sha256=sha(target), source_body_sha256=sha(code),
                         target_hex=target.hex(), source_size=len(code), comparison=result,
                         relocations=masks, bindings=edges))
        raw.extend(code)
    print(count, "mutations rejected")
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    prior = {0x3d9e9c0, 0x3d9ea90, 0x44dbc00}
    windows = [dict(start=r["start"], end=r["end"]) for r in rows
               if r["comparison"] and r["comparison"]["relocation_qualified"] and r["start"] not in prior]
    return dict(target_sha256=SHA256, records=rows, windows=windows), raw.hex()+"\n"


if __name__ == "__main__":
    main()
