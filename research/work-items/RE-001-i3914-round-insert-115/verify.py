"""Static #115 consensus vote comparison. All vote contents are opaque."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START = 0x28b1ab0
HISTORY = 0x234ab40
PEER = 0x2376960
DIGEST = ROOT / "research/work-items/RE-001-i3914-digest-vote-pair-115"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return sha256(data).hexdigest()


def disasm(body):
    require(body, "empty body")
    code = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, 0))
    require(code and code[-1].address + code[-1].size == len(body), "decode")
    return code


def destination(raw, va, off):
    return va + off + 4 + int.from_bytes(raw[off:off+4], "little", signed=True)


def calls(native, body, fields):
    a, b = disasm(native), disasm(body)
    require(len(native) == 5216 and len(a) == 1062 and len(body) == 5250, "extent")
    left, right = ([i for i in ops if i.mnemonic == "call"] for ops in (a, b))
    require(len({r[0] for r in fields}) == len(fields), "duplicate field offset")
    refs = {r[0]: r for r in fields if r[1] in (4, 9)}
    require(len(left) == len(right) == len(refs) == 39, "call count")
    edges = {}
    for i, j in zip(left, right, strict=True):
        off = j.address + j.size - 4
        require(off in refs, "call offset")
        _, kind, add, symbol = refs[off]
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        require(i.bytes[:-4] == j.bytes[:-4] == opcode and add == -4 and
                j.bytes[-4:] == bytes(4), "call operand")
        dst = destination(native, START, i.address + i.size - 4)
        edges[i.address] = dict(source=j.address, destination=dst, symbol=symbol)
    for pc, token, dst in ((0x5f0, "11search_tree", 0x1d655e0), (0x60d, "16binary_search_by", 0x24cce40),
                           (0x765, "4Itery", 0x2385d50), (0xe09, "6quorum", 0x28aa050),
                           (0x1340, "4Take", HISTORY)):
        require(edges[pc]["destination"] == dst and token in edges[pc]["symbol"], "role")
    for first, second in ((0x5f0, 0xd7e), (0x60d, 0xd90), (0xe09, 0xebe), (0xe4f, 0xe96)):
        for k in ("symbol", "destination"):
            require(edges[first][k] == edges[second][k], "repeated role")
    return edges


def search(helper, start, count, slot):
    body = bytes.fromhex(helper["body"])
    code = disasm(body)
    calls = [i for i in code if i.mnemonic == "call"]
    if count == 1:
        require([i.op_str for i in calls] == ["rbx"], "tree comparator")
        pcs = [i.address+3 for i in code if i.bytes[:3] == b"\x48\x8b\x1d"]
        require(len(pcs) == 1 and pcs[0] < calls[0].address, "comparator load")
        prefix = b"\x48\x8b\x1d"
    else:
        pcs = [i.address+2 for i in calls]
        prefix = b"\xff\x15"
    require(len(pcs) == count and helper["fields"] == [[off, 9, -4, "memcmp"] for off in pcs],
            "memcmp relocations")
    placed = bytearray(body)
    for off in pcs:
        require(body[off-len(prefix):off+4] == prefix + bytes(4), "search operand")
        placed[off:off+4] = (slot - start - off - 4).to_bytes(4, "little", signed=True)
    return body, bytes(placed)


def collector(iterator):
    source = ROOT / "research/work-items/RE-002-node115-dep-recovery-map-writers"
    record = json.loads((source / "records.json").read_bytes())["models"][5]
    at = record["source_offset"]
    raw = (source / "bodies.bin").read_bytes()[at:at+834]
    peer = (DIGEST / "history.bin").read_bytes()
    require(len(peer) == len(raw) == 834 and sha(raw) == record["body_sha256"], "collector input")
    offsets = [f["offset"] for f in record["fields"]]
    require(offsets == [101, 295, 304, 564, 712, 792, 822, 830], "collector fields")
    placed = bytearray(raw)
    for field in record["fields"]:
        off = field["offset"]
        require(raw[off:off+4] == bytes(4) and field["addend"] == -4, "collector operand")
        if off in (101, 564):
            require("tree_next" in field["symbol"], "iterator")
            dst = iterator
        else:
            require(raw[off-2:off] == peer[off-2:off], "peer site")
            dst = destination(peer, PEER, off)
        placed[off:off+4] = (dst - HISTORY - off - 4).to_bytes(4, "little", signed=True)
    return raw, bytes(placed)


def report(target, body, fields, helpers, control):
    native = target.body(START, target.fdes[START]["end"] - START)
    edges = calls(native, body, fields)
    slot = runpy.run_path(str(DIGEST / "verify.py"))["import_slot"](target)
    output, rows = bytearray(), []
    for pc, count in ((0x5f0, 1), (0x60d, 5), (0x1340, 0)):
        addr = edges[pc]["destination"]
        if count:
            name = edges[pc]["symbol"].removeprefix(".text.")
            raw, data = search(helpers[name], addr, count, slot)
        else:
            raw, data = collector(edges[0x765]["destination"])
        require(target.fdes[addr]["end"] == addr+len(data) and target.body(addr, len(data)) == data,
                "placed helper " + hex(addr))
        rows.append(dict(start=addr, offset=len(output), length=len(data), before=sha(raw),
                         after=sha(data), gain=sum(x != y for x, y in zip(raw, data, strict=True))))
        output.extend(data)
    return dict(target_sha256=uc.SHA256, target_body_sha256=sha(native), source_sha256=sha(body),
                instructions=len(disasm(body)), fields=fields, control=control, memcmp=slot,
                calls=[dict(target=pc, **edge) for pc, edge in edges.items()], records=rows), bytes(output)


def landing_pads(body, sites):
    """Group calls by LSDA destination in first-use order. Keep absent and zero distinct."""
    labels, groups = {}, []
    for ins in disasm(body):
        if ins.mnemonic != "call":
            continue
        pc = ins.address + ins.size - 1
        hits = [(lp, action) for start, size, lp, action in sites if start <= pc < start + size]
        require(len(hits) <= 1, "ambiguous call site")
        if not hits:
            groups.append(None)
            continue
        lp, action = hits[0]
        groups.append([labels.setdefault(lp, len(labels)+1) if lp else 0, action])
    return dict(groups=groups, pads=list(labels))


def check_gap(native, body, linked, compiled):
    left, right = landing_pads(native, linked), landing_pads(body, compiled)
    require(left["groups"] == right["groups"] and len(left["groups"]) == 39, "call-site groups")
    require(min(left["pads"]) == 0x140f and min(right["pads"]) == 0x1429, "cleanup boundary")
    # Identify the first place the offsets between corresponding pads change.
    shifts = [b-a for a, b in sorted(zip(left["pads"], right["pads"], strict=True))]
    require(set(shifts) == {26, 34} and shifts == sorted(shifts), "landing pad shifts")
    def block(raw, begin, end):
        return [i.mnemonic + " " + i.op_str for i in disasm(raw) if begin <= i.address < end]
    require(block(native, 0x1434, 0x1436) == ["jmp 0x143a"], "node cleanup")
    require(block(body, 0x144e, 0x1458) ==
            ["mov r14, rax", "mov rbx, qword ptr [rsp + 8]", "jmp 0x145f"], "compiler cleanup")
    return dict(node=left, compiler=right, before_cleanup=26, within_cleanup=8)


def cleanup(edges, drops, prior):
    # The caller has two calls to Agreed::drop and one to its L1Map cleanup.
    pair = edges[0x1236]
    inner = edges[0x1427]
    require(pair["destination"] == edges[0x144d]["destination"] == 0x2931940 and
            pair["symbol"] == edges[0x144d]["symbol"] and inner["destination"] == 0x292e980,
            "cleanup calls")
    names = [r["symbol"].removeprefix(".text.") for r in (pair, inner)]
    require("6Agreed" in names[0] and "5L1Map" in names[1] and set(names) == set(drops),
            "cleanup types")
    outer, single = (drops[n] for n in names)
    require([f[:3] for f in outer["fields"]] ==
            [[103, 9, -4], [151, 4, -4], [274, 9, -4], [311, 4, -4],
             [344, 4, -4], [352, 4, -4], [358, 9, -4]], "pair fields")
    require(outer["fields"][4][3].removeprefix(".text.") == names[1], "cleanup symbol")
    src = bytes.fromhex(outer["body"])
    require(len(src) == len(prior) == 362 and prior[343:348] == b"\xe8" + bytes(4), "cleanup site")
    plain = bytearray(prior)
    for off, _, _, _ in outer["fields"]:
        plain[off:off+4] = bytes(4)
    require(plain == src, "unlinked pair")
    placed = bytearray(prior)
    placed[344:348] = (inner["destination"] - pair["destination"] - 348).to_bytes(4, "little", signed=True)
    require(len(bytes.fromhex(single["body"])) == 171, "inner extent")
    require([f[:3] for f in single["fields"]] == [[98, 9, -4], [151, 4, -4]], "map fields")
    mapped = bytearray.fromhex(single["body"])
    for (off, kind, add, name), pos in zip(single["fields"], (103, 151), strict=True):
        require([kind, add, name] == outer["fields"][0 if pos == 103 else 1][1:], "shared symbol")
        dst = destination(prior, pair["destination"], pos)
        mapped[off:off+4] = (dst - inner["destination"] - off - 4).to_bytes(4, "little", signed=True)
    return bytes(placed), bytes(mapped)


def iterator(peer, prior):
    # Two LEA / indirect unwrap_failed / UD2 sequences, 15 bytes each.
    require(len(peer) == 534 and len(prior) == 555, "iterator sizes")
    placed = bytearray(prior)
    for off in (528, 543):
        other = off - 21
        for code, start, field in ((peer, 0x2385d50, other), (prior, 0x238db80, off)):
            require(code[field-3:field] == b"\x48\x8d\x3d" and code[field+4:field+6] == b"\xff\x15"
                    and destination(code, start, field+6) == 0x64df830
                    and code[field+10:field+12] == b"\x0f\x0b", "panic path")
        require(prior[off:off+4] == bytes(4), "iterator placeholder")
        dst = destination(peer, 0x2385d50, other)
        placed[off:off+4] = (dst - 0x238db80 - off - 4).to_bytes(4, "little", signed=True)
    return bytes(placed)


def related(target, edges, drops):
    work = ROOT / "research/work-items"
    pair = (work / "RE-001-i3906-foundation-relocations-wave3/placed.bin").read_bytes()[132784:133146]
    result, mapped = cleanup(edges, drops, pair)
    require(target.body(0x292e980, 171) == mapped, "inner cleanup")
    require(edges[0x988]["destination"] == edges[0xba8]["destination"] == 0x238db80
            and edges[0x988]["symbol"] == edges[0xba8]["symbol"]
            and "4next" in edges[0x988]["symbol"], "claim iterator")
    peer = (work / "RE-002-node115-wave20-mono-link/linked-code.bin").read_bytes()[1105:1639]
    prior = (work / "RE-002-node115-sysroot-imports-link/linked-code.bin").read_bytes()[275779:276334]
    return [(0x2931940, pair, result), (0x238db80, prior, iterator(peer, prior))]


def replay_cleanup(target, body, fields, drops):
    native = target.body(START, 5216)
    edges = calls(native, body, fields)
    gap = check_gap(native, body, target.frame(START)["sites"], drops["sites"])
    merged, rows = bytearray(), []
    definitions = {k: v for k, v in drops.items() if k != "sites"}
    for addr, prior, placed in related(target, edges, definitions):
        require(target.fdes[addr]["end"] == addr + len(placed)
                and placed == target.body(addr, len(placed)), "cleanup placement")
        rows.append(dict(start=addr, offset=len(merged), length=len(placed), before=sha(prior),
                         after=sha(placed), confirmed=sum(a != b for a, b in zip(prior, placed, strict=True))))
        merged.extend(placed)
    return dict(gap=gap, definitions=drops, records=rows), bytes(merged)


def check_local(native, linked, body, fields, sites):
    """End-relative diagnostic only. Neither body is trimmed for the registry."""
    delta = len(native) - len(body)
    require(len(native) == 5216 and len(body) == 5199 and delta == 17, "local extent")
    left, right = landing_pads(native, linked), landing_pads(body, sites)
    require(len(left["groups"]) == 39 and left["groups"] == right["groups"], "local call grouping")
    require(len(left["pads"]) == 12 and min(left["pads"]) == 0x140f and
            left["pads"] == [pc + delta for pc in right["pads"]], "local pad alignment")
    start = 0x1340
    code = disasm(body)
    require(len(code) == 1056 and any(i.address == start-delta for i in code), "local instructions")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ends = {i.address + i.size: i for i in decoder.disasm(body, 0)}
    covered = set()
    for offset, kind, addend, symbol in fields:
        if offset + delta < start:
            continue
        ins = ends.get(offset + 4)
        require(ins and addend == -4 and symbol and body[offset:offset+4] == bytes(4), "suffix field")
        if kind == 4:
            require(ins.bytes[0] == 0xe8 and ins.size == 5, "suffix direct call")
        else:
            require(kind in (2, 9) and ins.address + ins.disp_offset == offset and
                    ins.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and
                    o.mem.base == capstone.x86.X86_REG_RIP for o in ins.operands), "suffix operand")
        covered.update(range(offset, offset+4))
    require(len(fields) == 43 and len(covered) == 60, "suffix coverage")
    require(all(body[i] == native[i+delta] for i in range(start-delta, len(body)) if i not in covered),
            "suffix mismatch")
    # Compare the preceding block separately, including every displacement.
    differences = [i for i in range(0x1255, start) if body[i-delta] != native[i]]
    require(differences == [0x12fd, 0x1302, 0x1307, 0x130c, 0x1311, 0x1316,
                            0x131f, 0x1324, 0x1329, 0x132e, 0x133f] and
            all(native[i] - body[i-delta] == 16 for i in differences), "stack differences")
    return dict(sha256=sha(body), fields=fields, sites=sites, stack_differences=differences,
                source_start=start-delta, target_start=start, suffix_size=len(native)-start,
                non_relocation_bytes=len(native)-start-len(covered), cleanup_size=len(native)-min(left["pads"]))


def compare_borrow(native, linked, body, fields, sites):
    """Compare the two full instruction streams without changing either byte sequence."""
    require((len(native), len(body)) == (5216, 5166), "borrow extents")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    node, rust = ([*decoder.disasm(b, 0)] for b in (native, body))
    require(len(node) == 1062 and len(rust) == 1051 and
            all(code[-1].address + code[-1].size == len(b)
                for code, b in ((node, native), (rust, body))), "borrow decode")

    def block(code, start, end, expected):
        part = [i for i in code if start <= i.address < end]
        require(part and part[0].address == start and part[-1].address + part[-1].size == end
                and [i.mnemonic + " " + i.op_str for i in part] == expected, "signer or schedule block")

    # Two in-place tests in #115 instead jump to the existing test in the build.
    load_map = "mov rsi, qword ptr [rsp + 0x20]"
    tag = ["mov ecx, dword ptr [rsp + 0x1c]", "cmp cl, 3"]
    for code in (node, rust):
        block(code, 0x180, 0x18e, [load_map, *tag, "je 0x197"])
    block(node, 0x143, 0x14e, [*tag, "je 0x197", "jmp 0x18e"])
    block(rust, 0x143, 0x145, ["jmp 0x185"])
    block(node, 0x123e, 0x1255, [load_map, *tag, "jne 0x18e", "jmp 0x197"])
    block(rust, 0x121e, 0x1223, ["jmp 0x180"])

    # The same three instructions appear once each. Check both original orders.
    pair = ["shl eax, 5", "mov qword ptr [rsp + 0x168], rax"]
    block(node, 0x8ac, 0x8bd, [*pair, "inc r14", "test r15, r15"])
    block(rust, 0x88c, 0x89d, ["inc r14", *pair, "test r15, r15"])

    def remaining(code, ranges):
        return [i for i in code if i.mnemonic != "nop" and
                not any(lo <= i.address < hi for lo, hi in ranges)]

    a = remaining(node, [(0x143, 0x14e), (0x123e, 0x1255)])
    b = remaining(rust, [(0x143, 0x145), (0x121e, 0x1223)])
    at = next(j for j, i in enumerate(b) if i.address == 0x88c)
    b.insert(at+2, b.pop(at))
    require(len(a) == len(b) == 1018, "instruction count")
    mapping = {j.address: i.address for i, j in zip(a, b, strict=True)}
    rels = {off: (kind, add, name) for off, kind, add, name in fields}
    require(len(rels) == len(fields) == 43, "compiler field count")
    jumps, equal, operands = 0, 0, []
    for i, j in zip(a, b, strict=True):
        require(i.mnemonic == j.mnemonic and i.size == j.size, "operation")
        off = j.address + j.size - 4
        if j.mnemonic.startswith("j"):
            require(i.bytes[:i.imm_offset] == j.bytes[:j.imm_offset] and
                    i.operands[0].type == j.operands[0].type == capstone.x86.X86_OP_IMM
                    and mapping.get(j.operands[0].imm) == i.operands[0].imm, "branch destination")
            require(not (0x8ac <= i.operands[0].imm <= 0x8ba), "branch into schedule")
            jumps += 1
        elif off in rels:
            kind, add, name = rels.pop(off)
            require(name and add == -4 and j.bytes[-4:] == bytes(4)
                    and i.bytes[:-4] == j.bytes[:-4], "compiler field")
            if kind == 4:
                require(j.mnemonic == "call" and j.bytes[0] == 0xe8, "call form")
            else:
                require(kind in (2, 9) and j.address + j.disp_offset == off and j.disp_size == 4
                        and any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                                for o in j.operands), "RIP form")
            operands.append([i.address, j.address, destination(native, START, i.address+i.size-4)])
        else:
            require(i.bytes == j.bytes, "fixed bytes")
            equal += 1
    require(not rels and jumps == 159 and equal == 816, "comparison totals")
    left, right = landing_pads(native, linked), landing_pads(body, sites)
    require(left["groups"] == right["groups"] and len(left["groups"]) == 39 and
            [mapping.get(p) for p in right["pads"]] == left["pads"], "borrow landing pads")
    padding = [[i.address, i.size] for i in node if i.mnemonic == "nop"]
    other = [[i.address, i.size] for i in rust if i.mnemonic == "nop"]
    require([sum(n for _, n in group) for group in (padding, other)] == [275, 252], "padding")
    return dict(sha256=sha(body), fields=fields, sites=sites, equal_instructions=equal,
                jumps=jumps, operands=operands, node_nops=padding, compiler_nops=other)


def location(target, addr):
    import struct

    sec = target.secs[".data.rel.ro"]
    off = addr - sec["address"]
    require(0 <= off <= sec["size"]-24, "location section")
    length, line, col = struct.unpack_from("<QII", target.data, sec["offset"]+off+8)
    data = target.secs[".rodata"]
    start = int(target.slots[addr], 16) - data["address"]
    require(0 <= start <= data["size"]-length, "location filename")
    start += data["offset"]
    return [Path(target.data[start:start+length].decode()).name, line, col]


def place_pair(target, body, fields, frame, locations, control):
    require(len(body) == len(control) == target.fdes[START]["end"]-START == 5216, "paired extent")
    require(len(fields) == 43 and len(disasm(body)) == 1062, "paired structure")
    native = target.body(START, 5216)
    linked = target.frame(START)
    for key in (*uc.FIELDS, "sites"):
        value = linked[key]
        if key == "cfa":
            require(bytes.fromhex(frame[key]) == value, "paired CFA")
        else:
            expected = value.hex() if isinstance(value, bytes) else json.loads(json.dumps(value))
            require(frame[key] == expected, "paired " + key)
    differences = [i for i, (a, b) in enumerate(zip(body, control, strict=True)) if a != b]
    require(differences == list(range(0x8ac, 0x8ba)), "schedule control")
    require(control[0x8ac:0x8af] == body[0x8b7:0x8ba] and
            control[0x8af:0x8ba] == body[0x8ac:0x8b7], "increment order")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ends = {i.address+i.size: i for i in decoder.disasm(body, 0)}
    output = bytearray(body)
    destinations, occupied = [], set()
    for off, kind, addend, symbol in fields:
        ins = ends.get(off+4)
        require(ins and symbol and addend == -4 and body[off:off+4] == bytes(4), "paired field")
        require(not occupied.intersection(range(off, off+4)), "paired overlap")
        occupied.update(range(off, off+4))
        if kind == 4:
            require(ins.size == 5 and ins.bytes[0] == 0xe8, "paired direct")
        else:
            require(kind in (2, 9) and ins.address + ins.disp_offset == off and ins.disp_size == 4
                    and any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                            for o in ins.operands), "paired RIP")
            require(ins.mnemonic == ("lea" if kind == 2 else "call"), "paired operand role")
        dst = destination(native, START, off)
        if kind == 2:
            require(locations[str(off)] == location(target, dst), "panic location")
        output[off:off+4] = (dst-START-off-4).to_bytes(4, "little", signed=True)
        destinations.append(dst)
    require(len(locations) == 4 and len(occupied) == 172, "paired coverage")
    require(output == native, "non-relocation difference")
    return bytes(output), destinations


def match(target, raw, fields, frame, helpers, locations, control, baseline, trees):
    placed, destinations = place_pair(target, raw, fields, frame, locations, control)
    # Reuse the independent call audit, including GOT roles and helper comparisons.
    peer = ROOT / "research/work-items/RE-001-i3914-vote-tracker-28b1ab0/verify.py"
    audit = runpy.run_path(str(peer))["report"]
    report = audit(target, [[baseline.hex(), []], [raw.hex(), fields], helpers, trees])
    require(report["target_instructions"] == report["probe_instructions"] == 1062 and
            all(int(x, 16)-START == int(y, 16) for x, y, _ in report["calls"]), "call alignment")
    return dict(audit=report, destinations=destinations, sha256=sha(raw), placed_sha256=sha(placed),
                before=sum(a == b for a, b in zip(placed, raw, strict=True)), control_sha256=sha(control),
                baseline_sha256=sha(baseline), fields=fields, frame=frame, locations=locations,
                trees=trees), placed


def verify_match(target, rebuild):
    saved = json.loads((HERE / "matched.json").read_bytes())
    objects = json.loads((HERE / "definitions.json").read_bytes())
    raw = (HERE / "paired.bin").read_bytes()
    control = (HERE / "replace.bin").read_bytes()
    if rebuild:
        import build
        body, fields, frame, helpers, locations, other, baseline, trees = build.rebuild_match(ROOT)
        require(body == raw and other == control and objects == dict(
            baseline=baseline.hex(), helpers=helpers), "compiler evidence")
    else:
        fields, frame, locations, trees = (saved[k] for k in ("fields", "frame", "locations", "trees"))
        helpers, baseline = objects["helpers"], bytes.fromhex(objects["baseline"])
    result, placed = match(target, raw, fields, frame, helpers, locations, control, baseline, trees)
    require(result == saved and placed == (HERE / "linked.bin").read_bytes(), "matched record")
    print("5216/5216 after measured placement, 5044/5044 outside 43 fields, 39 calls")


def supplemental(target, primary, cases):
    """Compare the four other typed helpers without changing the primary build verdict."""
    import re

    def signature(name):
        # The standalone crate disambiguators differ. Keep all type and method tokens.
        return re.sub(r"Cs[a-zA-Z0-9]+_(?=4base|20signature_pair_probe)", "Cs_", name)

    caller = target.body(START, 5216)
    other = bytes.fromhex(cases["caller"])
    require(len(other) == 6949, "iterator build caller")
    observations = []
    for addr, pc, size, helper in zip(
            (0x238db80, 0x2385d50, 0x24214d0, 0x24231d0),
            (0x988, 0x765, 0xde0, 0xd49), (555, 534, 427, 388),
            cases["iterators"] + cases["entries"], strict=True):
        require(caller[pc] == 0xe8 and destination(caller, START, pc+1) == addr, "caller link")
        name = primary["audit"]["names"][hex(addr)]
        require(not primary["audit"]["comparisons"][hex(addr)]["equal_outside_fields"],
                "revisit primary build")
        require(signature(name) == signature(helper["name"]), "typed helper")
        body, fields = bytes.fromhex(helper["body"]), helper["fields"]
        require(len(body) == size and target.fdes[addr]["end"] == addr+size, "helper extent")
        linked = target.frame(addr)
        for key in (*uc.FIELDS, "sites"):
            v = linked[key]
            expected = v.hex() if isinstance(v, bytes) else json.loads(json.dumps(v))
            require(expected == helper["unwind"][key], "helper unwind " + key)
        native = target.body(addr, size)
        offsets, dst = set(), []
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        decoder.detail = True
        ends = {i.address+i.size: i for i in decoder.disasm(body, 0)}
        require(size in ends, "helper decode")
        for off, kind, add, symbol in fields:
            ins = ends.get(off+4)
            require(ins and body[off:off+4] == bytes(4) and add == -4 and symbol, "helper field")
            if kind == 4:
                require(ins.size == 5 and ins.bytes[0] == 0xe8, "helper branch")
            else:
                require(kind in (2, 9) and ins.disp_size == 4 and ins.address+ins.disp_offset == off and
                        any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                            for o in ins.operands), "helper RIP")
            offsets.update(range(off, off+4))
            dst.append(destination(native, addr, off))
        require(len(offsets) == 4*len(fields) and all(x == y or i in offsets
                for i, (x, y) in enumerate(zip(body, native, strict=True))), "helper fixed bytes")
        if addr in (0x238db80, 0x2385d50):
            require(helper["name"] == name and name in primary["trees"], "iterator name")
            calls = [o for o, k, a, n in cases["fields"] if n == name and k == 4 and a == -4]
            require(len(calls) == (2 if addr == 0x238db80 else 3)
                    and all(other[o-1:o+4] == b"\xe8" + bytes(4) for o in calls), "iterator links")
            require([r[1] for r in fields] == [2, 9, 2, 9] and helper["locations"] ==
                    [[fields[i][0], *location(target, dst[i])] for i in (0, 2)], "iterator locations")
            require(all("unwrap_failed" in fields[i][3] and target.slots[dst[i]] == "0x1680c10"
                        for i in (1, 3)), "unwrap slots")
        else:
            require([r[1] for r in fields] == [4, 4, 2, 2, 9] and "12insert_entry" in fields[0][3]
                    and "10insert_mut" in fields[1][3] and dst[0] in target.fdes and dst[1] in target.fdes,
                    "default insertions")
            section = target.secs[".rodata"]
            ix = dst[2] - section["address"]
            require(0 <= ix <= section["size"]-20, "message address")
            ix += section["offset"]
            require(helper["data"] == ["Out of bounds access", ["lib.rs", 172, 63]] and
                    target.data[ix:ix+20] == helper["data"][0].encode(), "bounds message")
            require(location(target, dst[3]) == ["entry.rs", 64, 17], "target bounds location")
            require("expect_failed" in fields[4][3] and target.slots[dst[4]] == "0x1680bd0", "expect slot")
        observations.append(dict(start=addr, length=size, fixed=size-len(offsets), destinations=dst,
                                 source_sha256=sha(body), target_sha256=sha(native)))
    return observations


def verify_supplement(target, rebuild):
    saved = json.loads((HERE / "supplement.json").read_bytes())
    primary = json.loads((HERE / "matched.json").read_bytes())
    cases = saved["cases"]
    if rebuild:
        import build

        def compile_helpers():
            body, fields, steps = build.compile_case(ROOT, primary["trees"], "iterators")
            return dict(caller=body.hex(), fields=fields, iterators=steps, entries=build.entries(ROOT))

        for _ in range(2):
            require(json.loads(json.dumps(compile_helpers())) == cases, "supplemental build")
    require(supplemental(target, primary, cases) == saved["observations"], "supplemental replay")
    print("separate builds: 4 typed helpers, 1832/1832 fixed bytes, 18 fields, 4 unwind matches")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--rebuild-match", action="store_true")
    ap.add_argument("--rebuild-helpers", action="store_true")
    args = ap.parse_args()
    saved = json.loads((HERE / "records.json").read_bytes())
    helpers = json.loads((HERE / "helpers.json").read_bytes())
    body = (HERE / "insert.bin").read_bytes()
    cleanup_record = json.loads((HERE / "cleanup.json").read_bytes())
    drops = cleanup_record["definitions"]
    if args.rebuild:
        import build
        raw, fields, rebuilt, drops, baseline = build.rebuild(ROOT)
        require(raw == body and rebuilt == helpers, "compiler outputs")
        control = dict(size=len(baseline), sha256=sha(baseline))
    else:
        fields, control = saved["fields"], saved["control"]
    local = json.loads((HERE / "local.json").read_bytes())
    alternate = (HERE / "local.bin").read_bytes()
    if args.rebuild:
        rebuilt_body, refs, sites = build.rebuild_local(ROOT)
        require(rebuilt_body == alternate and refs == local["fields"] and
                json.loads(json.dumps(sites)) == local["sites"], "local rebuild")
    borrow = json.loads((HERE / "borrow.json").read_bytes())
    variant = (HERE / "borrow.bin").read_bytes()
    if args.rebuild:
        compiled, refs, sites = build.rebuild_local(ROOT, "borrow")
        require(compiled == variant and refs == borrow["fields"] and
                json.loads(json.dumps(sites)) == borrow["sites"], "borrow rebuild")
    target = uc.load_target()
    verify_supplement(target, args.rebuild or args.rebuild_helpers)
    verify_match(target, args.rebuild or args.rebuild_match)
    replay = compare_borrow(target.body(START, 5216), target.frame(START)["sites"],
                            variant, borrow["fields"], borrow["sites"])
    require(replay == borrow, "borrow evidence")
    print("borrowed claim: 1018 paired instructions, 27 signer bytes and 23 padding bytes differ")
    result = check_local(target.body(START, 5216), target.frame(START)["sites"],
                         alternate, local["fields"], local["sites"])
    require(result == local, "local evidence")
    print("local claim: 5199 vs 5216, 12 pads aligned, 228/228 outside suffix fields")
    data, placed = report(target, body, fields, helpers, control)
    evidence, code = replay_cleanup(target, body, fields, drops)
    require(evidence == cleanup_record and code == (HERE / "cleanup.bin").read_bytes(), "cleanup replay")
    require(data == saved and placed == (HERE / "placed.bin").read_bytes(), "evidence")
    print("39 calls, 12 pads, 26 + 8 byte gap, three fields corroborated, earlier control extent mismatch")


if __name__ == "__main__":
    main()
