#!/usr/bin/env python3
"""Check compiler evidence and #115 independently. No target execution or registry inputs."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

from capture import capture, digest

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--build", type=Path, action="append", default=[])
    args = parser.parse_args()
    sys.path[:0] = [str(args.root / "tools"),
                    str(args.root / "research/work-items/RE-009-node115-abci-checkpoint-execution")]
    from verify import Target, operands
    from byte_progress import compare, require
    from unwind_compare_115 import Image, trimmed

    bundle = json.loads((HERE / "compiler.json").read_text(encoding="utf-8"))
    for name, h in bundle["sources"].items():
        require(digest((HERE / name).read_bytes()) == h, name)
    for key, item in bundle["bodies"].items():
        require(digest(bytes.fromhex(item["raw"])) == key, key)
    for directory in args.build:
        require(capture(directory) == bundle, "object extraction changed")
        print("Fresh typed, bare, flat objects agree with compiler.json")
    n = Target()
    require(digest(n.data) == SHA, "wrong node")
    print("Linux x86-64 node #115", SHA)
    image = Image(n.data)
    modes = bundle["modes"]
    typed = modes["typed"]

    def record(role, mode="typed"):
        return bundle["bodies"][modes[mode][role]["body"]]

    def raw(role, mode="typed"):
        return bytes.fromhex(record(role, mode)["raw"])

    def relas(role, mode="typed"):
        return [dict(offset=off, kind=kind, addend=add)
                for off, kind, add in record(role, mode)["fields"]]

    def fields(va):
        b = n.body(va)
        return {off: dest for off, (_, dest) in
                operands(n.disassemble(va, b), va, va+len(b)).items()}

    def check(role, va):
        src, actual, rel = raw(role), n.body(va), relas(role)
        comp = compare(src, actual, rel)
        require(comp["relocation_qualified"], f"{role} body {va:#x}")
        f, frame = fields(va), image.frame(va)
        require(sorted(f) == [r["offset"] for r in rel], "operand boundary")
        require(frame["range"] == len(src) and frame["cie"].hex() == record(role)["cie"]
                and trimmed(frame["cfa"]) == trimmed(bytes.fromhex(record(role)["cfa"]))
                and frame["lsda"] is None and frame["personality"] is None, "unwind record")
        print(f"{role:15} {va:#09x} size={len(src)} raw={comp['raw_equal_bytes']} "
              f"fields={len(f)} outside={comp['non_relocation_bytes']} differences=0 "
              f"sha256={digest(actual)}")
        return f

    def candidates(role):
        # Enumerate every same-length indexed .text FDE. Only compiler RELA bytes may vary.
        src, offsets = raw(role), [r["offset"] for r in relas(role)]
        hits, count = {}, 0
        for va, row in n.fdes.items():
            if row["end"] - va != len(src) or n.section(va)["name"] != ".text":
                continue
            count += 1
            b = bytearray(n.body(va))
            for off in offsets:
                b[off:off+4] = bytes(4)
            if src == b:
                f = fields(va)
                require(sorted(f) == offsets, "candidate operand boundary")
                hits[va] = f
        print(f"{role} same length={count} outside-field matches={len(hits)}")
        return hits

    # Find the core formatter and the direct method before inspecting the error parents.
    core, = candidates("core")
    c = check("core", core)
    require("8Ipv4Addr" in typed["core"]["symbol"] and "7Display3fmt" in typed["core"]["symbol"],
            "unexpected core formatter")
    require([n.read(c[k], 11).hex() for k in (100, 221)] == typed["core"]["dots"]
            == ["c0012ec0012ec0012ec000"]*2, "dotted decimal")
    write = c[114]
    require(write == c[231] and n.relative[write] == 0x1680500, "fmt::write")
    require(typed["core"]["write"] == [typed["display"]["write"]]*2, "source write edges")
    for role in ("ip_debug", "bare_ip"):
        require(typed[role]["core"] == typed["core"]["symbol"], role)
    all_thunks = candidates("bare_ip")
    thunks = {a for a, f in all_thunks.items() if n.relative.get(f[5]) == core}
    print("IPv4 thunks", *map(hex, sorted(thunks)))
    require(len(all_thunks) == 101 and len(thunks) == 4, "IPv4 thunk count")
    for va in sorted(thunks):
        check("bare_ip", va)

    def find(role, off):
        hits = candidates(role)
        require(typed[role]["ip"] == typed["bare_ip"]["symbol"]
                and typed[role]["write"] == typed["display"]["write"]
                and typed[role]["template"] == "c000", "compiler callback")
        for va, f in sorted(hits.items()):
            print(" ", hex(va), *map(hex, f.values()))
        va, = [a for a, f in hits.items() if f[off] in thunks]
        require(n.read(hits[va][off+19], 2).hex() == "c000" and hits[va][off+30] == write,
                "IP formatter template or writer")
        return va, hits

    direct, anchors = find("direct", 0x13)
    # Only 301-, 9-, 58- and 2465-byte starts enter the prediction, never 61-byte bodies.
    display, = candidates("display")
    d = check("display", display)
    current = d[0x1c7]
    anchor_fields = check("direct", direct)
    # Place using the disjoint direct method's destinations, never the adapter's fields.
    def placed(destinations):
        b = bytearray(raw("current"))
        for r, dest in zip(relas("current"), destinations, strict=True):
            off = r["offset"]
            struct.pack_into("<i", b, off, dest - (current + off) + r["addend"])
        return bytes(b)

    predicted = placed(anchor_fields.values())
    require(predicted == n.body(current), "disjoint placement")
    # A second test recovers the address from every candidate's child. No parent input.
    from_children, adapters = find("current", 0x16)
    require(from_children == current and len(anchors) == 7 and len(adapters) == 15, "competing bodies")
    check("current", current)
    for i in range(len(predicted)):
        mutant = bytearray(predicted)
        mutant[i] ^= 1
        require(mutant != n.body(current), "single-bit control")
        require(compare(raw("current"), mutant, relas("current"))["relocation_qualified"]
                == any(r["offset"] <= i < r["offset"] + 4 for r in relas("current")), "wrong mask")
    print("61 low-bit mutations rejected by exact placement, 12 survive RELA masking")
    sibling = adapters[0x1692bf0]
    require(placed(sibling.values()) != predicted and sibling[0x16] == 0x1696d50
            and sibling[0x16] not in thunks, "directory twin escaped")
    for alias in thunks - {anchor_fields[0x13]}:
        require(placed([alias, anchor_fields[0x26], anchor_fields[0x31]]) != predicted, "copy ambiguity")
    print("Disjoint 58-byte anchor predicts all 61 adapter bytes", digest(predicted))

    # Verify both complete parent bodies, and reconstruct their jump-table entries from RELA.
    debug, = candidates("debug")
    plain = 0x2e30d40
    g = check("debug", debug)
    for role, start, table in (("display", display, d[10]), ("debug", debug, g[25])):
        entries = typed[role]["cases"]
        boundaries = {i.address for i in n.disassemble(start, n.body(start))}
        require(len(entries) == 46 and all(start + x in boundaries for x in entries), "bad arm")
        require(n.read(table, 184) == b"".join(struct.pack("<i", start+x-table) for x in entries),
                "dispatch table")
        print(role, "table", hex(table), "46/46 entries tag 33,34", *[hex(start+x) for x in entries[33:35]])
    require(typed["display"]["cases"][33:35] == [0x2df, 0x18a]
            and typed["debug"]["cases"][33:35] == [0x351, 0x183], "dispatch offsets")
    template = bytes.fromhex(typed["display"]["template"])
    require(n.read(d[0x1ee], len(template)) == template ==
            b"\x1bValidator and IP mismatch: \xc0\x01 \xc0\x04 != \xc0\0", "mismatch template")
    require(d[0x1c7] == current and d[0x1f9] == write and d[0x2f1] in thunks, "callback bindings")
    require(d[0x2f1] != anchor_fields[0x13], "two different native copies expected")
    check("validator", d[0x1b1])
    require(g[0x3af] == d[0x2f1] and n.read(g[0x367], 18) == b"NodeMsgDeserialize",
            "neighboring IPv4 arm")
    require(typed["debug"]["tables"][2]["method"] == typed["expected"]["symbol"],
            "option callback correspondence")
    print("Display callback fields", *[f"+{k:#x}={d[k]:#x}" for k in (0x1b1, 0x1c7, 0x1db, 0x2f1)])

    # Follow the two indirections to the node_ip data in argument pair 1.
    def trace(start, instructions):
        code = {i.address-start: (i.mnemonic, i.op_str) for i in n.disassemble(start, n.body(start))}
        for off, expected in instructions.items():
            require(" ".join(code[off]) == expected, f"argument trace changed at {start+off:#x}")
    trace(display, {
        0x18a: "lea rax, [rdi + 1]", 0x18e: "lea rcx, [rdi + 0x15]", 0x192: "add rdi, 0x19",
        0x19b: "mov qword ptr [rsp + 8], rcx", 0x1ba: "lea rax, [rsp + 8]",
        0x1bf: "mov qword ptr [rsp + 0x20], rax", 0x1cb: "mov qword ptr [rsp + 0x28], rax",
        0x1f2: "lea rcx, [rsp + 0x10]",
    })
    trace(current, {4: "mov rax, qword ptr [rdi]", 7: "mov qword ptr [rsp], rax",
                    11: "mov rax, rsp", 14: "mov qword ptr [rsp + 8], rax"})
    trace(debug, {0x10: "mov rax, qword ptr [rdi]", 0x187: "lea r14, [rax + 0x15]",
                  0x1f6: "mov rcx, r14", 0x1f9: "call r12"})
    trace(plain, {0x184: "lea r14, [rdi + 0x15]", 0x1f3: "mov rcx, r14", 0x1f6: "call r12"})

    # Independent serializer cross-check. This is a native field observation only.
    serializer = 0x5a758f0
    serial = fields(serializer)
    table = serial[0x18]
    require(table + struct.unpack("<i", n.read(table+34*4, 4))[0] == serializer+0x2ad, "serializer arm")
    require([serial[k] for k in (0x341, 0x364, 0x387)] == [g[k] for k in (0x1bb, 0x1e3, 0x1ff)],
            "serializer field names")
    trace(serializer, {0xc: "mov r14, rsi", 0x35d: "lea rcx, [r14 + 0x15]", 0x380: "add r14, 0x19",
                       0x395: "mov rcx, r14"})
    cur, opt = fields(serial[0x373]), fields(serial[0x399])
    require(cur[0x73] == opt[0x85] and n.read(cur[0x73], 2) == b"Ip"
            and cur[0x83] == opt[0x95] == 0x51064f0, "Ip serializer paths")
    print("Serializer tag 34", hex(serializer+0x2ad), "names, +21/+25 and Ip handlers",
          hex(serial[0x373]), hex(serial[0x399]))

    # A second Debug dispatch is tied to the consensus/state.rs Location by its dyn Debug table.
    state, vtable = fields(0x2e1b6b0), 0x6451a60
    loc = state[0x1b22]
    require(state[0x1b1b] == vtable and n.read(n.relative[loc], 27) == b"node/src/consensus/state.rs"
            and struct.unpack("<QII", n.read(loc+8, 16)) == (27, 123, 106), "state anchor")
    drop = n.relative[vtable]
    require(n.relative[vtable+24] == plain and n.read(vtable+8, 16) == struct.pack("<QQ", 72, 8),
            "error dyn Debug table")
    pg = fields(plain)
    require(pg[22] + struct.unpack("<i", n.read(pg[22]+34*4, 4))[0] == plain+0x180, "plain Debug")
    for name, mapping, adjust in (("reference", g, 0), ("plain", pg, 3)):
        names = [n.read(mapping[k-adjust], len(label)).decode()
                 for k, label in zip((0x19e, 0x1bb, 0x1e3, 0x1ff), typed["debug"]["names"], strict=True)]
        require(names == typed["debug"]["names"] == ["ValidatorIPMismatch", "validator", "node_ip", "expected_ip"],
                "arm names")
        require(n.relative[mapping[0x1c9-adjust]] == 0x167d950 and
                "DebugStruct5field" in typed["debug"]["field"], "DebugStruct::field")
        methods = []
        for off, table, layout in zip((0x1c2, 0x1ea, 0x206), typed["debug"]["tables"],
                                      ((20, 1), (4, 1), (8, 8)), strict=True):
            at = mapping[off-adjust]
            require(n.read(at, 32).hex() == table["raw"] and n.read(at, 32) ==
                    struct.pack("<QQQQ", 0, *layout, 0) and
                    [k for k in range(0, 32, 8) if at+k in n.relative] == [24], "field table")
            methods.append(n.relative[at+24])
            print(name, hex(at), layout, "method", hex(methods[-1]))
        if not adjust:
            require(methods[2] == d[0x1db], "same native callback for expected_ip")
        check("validator_debug", methods[0])
        option = check("expected", methods[2])
        trace(methods[2], {0x10: "mov rax, qword ptr [rdi]", 0x13: "cmp byte ptr [rax], 1",
                           0x18: "inc rax"})
        require([n.read(option[k], 4).decode() for k in (0x2e, 0x61)] == typed["expected"]["literals"]
                == ["Some", "None"] and option[0x9f] == option[0x114], "option path")
        for role, va, offset in (("node_debug", methods[1], 0x23), ("inner", option[0x9f], 0x26)):
            f = check(role, va)
            require(n.read(f[offset], 2).decode() == typed[role]["literal"] == "Ip" and
                    f[offset+75] == f[offset+188] and f[offset+75] in thunks
                    and typed[role]["ip"] == typed["ip_debug"]["symbol"], "Debug IPv4")
    calls = check("drop", drop)
    trace(drop, {4: "movzx eax, byte ptr [rdi]"})
    require(typed["drop"]["calls"] == ["sdallocx"]*2 and
            [n.relative[v] for v in calls.values()] == [0x635de30]*2, "allocator slot")
    insns = {i.address: i for i in n.disassemble(drop, n.body(drop))}

    def reaches_payload(tag):
        pc, equal = drop, False
        for _ in range(24):
            i = insns[pc]
            pc += i.size
            if i.mnemonic == "cmp":
                require(i.op_str.startswith("eax, "), "drop comparison")
                equal = tag == i.operands[1].imm
            elif i.mnemonic == "jmp" or i.mnemonic == "je" and equal:
                pc = i.operands[0].imm
            elif i.op_str.startswith("rsi, qword ptr [rdi"):
                return True
            elif i.mnemonic == "ret":
                return False
            else:
                require(i.mnemonic in ("push", "mov", "movzx", "add", "pop", "je"), "drop instruction")
        raise ValueError("nonterminating tag path")

    require([i for i in range(46) if reaches_payload(i)] == [16, 19, 32], "drop dispatch")
    print("Only tags 16, 19 and 32 reach a payload read in Drop")

    # Same-object shape controls. Swapping only the concrete IP type changes referents.
    for mode in ("bare", "flat"):
        for key in ("display", "debug", "drop"):
            require(record(key, mode) == record(key), f"{mode} parent shape")
    bare = modes["bare"]
    require(bare["current"] == {"symbol": bare["bare_ip"]["symbol"], "body": bare["bare_ip"]["body"]}
            and len(raw("current", "bare")) == 9 and len(raw("bare_debug", "bare")) == 6
            and bare["bare_debug"]["core"] == typed["core"]["symbol"], "bare control")
    require(record("current", "flat") == record("current"), "tuple Display must agree")
    for role, offset in (("node_debug", 0x28), ("inner", 0x2b)):
        different = [i for i, (a,b) in enumerate(zip(raw(role), raw(role,"flat"), strict=True)) if a != b]
        require(different == [offset] and modes["flat"][role]["literal"] == "NodeIp", "tuple Debug")
    print("Controls rejected: directory callback, three alternate thunks, bare IPv4 and tuple NodeIp")

    # Exact opcode forms only. Check the surviving LEA is an instruction in the owner's FDE.
    text = n.section(current)
    start = text["address"]
    data = n.read(start, text["size"])
    hits = []
    for m in re.finditer(rb"(?=([\x48-\x4f][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|[\xe8\xe9]|\xff[\x15\x25]))", data):
        end = m.end(1)+4
        if end <= len(data) and start+end+struct.unpack_from("<i", data, end-4)[0] == current:
            hits.append(start+m.start())
    require(hits == [display+0x1c4] and current not in n.relative.values(), "adapter references")
    print("One reference among scanned encodings", hex(hits[0]), "no RELATIVE slot")
    print("Argument trace and field corroboration")
    for base, lo, hi in ((display, 0x18a, 0x1fd), (debug, 0x183, 0x21a),
                         (plain, 0x180, 0x217), (0x5a758f0, 0x35d, 0x39d)):
        for i in n.disassemble(base, n.body(base)):
            if lo <= i.address-base < hi:
                print(f"{i.address:#x} {bytes(i.bytes).hex():<16} {i.mnemonic} {i.op_str}")
    print("PASS")


if __name__ == "__main__":
    main()
