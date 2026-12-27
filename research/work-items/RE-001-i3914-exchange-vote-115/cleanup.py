"""Static comparison of the global vote tracker with Linux node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys
from types import SimpleNamespace

import capstone as cs
from capstone import x86 as x

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

FLOW = runpy.run_path(str(HERE.parent / "RE-001-i3914-l1-indirect-115/verify.py"))
TRACKER = runpy.run_path(str(HERE / "verify.py"))
require, fields_for = TRACKER["check"], TRACKER["fields"]
START, END = TRACKER["START"], TRACKER["END"]
SHA, GOT = TRACKER["SHA"], TRACKER["GOT"]


def decode(blob, address=0):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(blob, address)}
    require(sum(i.size for i in ins.values()) == len(blob), "incomplete decode")
    return ins


def sequence(ins, frame, fields=None):
    """Resolve register calls to a unique reaching load on all incoming paths."""
    base = next(iter(ins))
    table = SimpleNamespace(frame=lambda _: frame)
    graph = FLOW["graph"](table, list(ins.values()), {})
    refs = {r[0]: r for r in fields or []}
    used, calls, locations = set(), [], []
    for i in ins.values():
        op = i.operands[0] if i.operands else None
        if i.group(cs.CS_GRP_JUMP):
            require(op.type == x.X86_OP_IMM and op.imm in ins, "branch")
        if i.mnemonic == "call":
            at = i
            if op.type == x.X86_OP_REG:
                at = FLOW["source"](ins, graph, i.address, i.op_str)
                require(at and at.mnemonic == "mov" and at.operands[1].type == x.X86_OP_MEM
                        and at.operands[1].mem.base == x.X86_REG_RIP, "ambiguous call register")
            kind = 4 if op.type == x.X86_OP_IMM else 9
        elif i.mnemonic == "lea" and i.operands[1].mem.base == x.X86_REG_RIP:
            at, kind = i, 2
        else:
            continue
        pos = at.address + at.size - 4
        require((kind == 4 and at.bytes[0] == 0xe8 and at.size == 5) or
                (kind != 4 and at.disp_size == 4 and at.disp_offset == at.size-4
                 and any(o.type == x.X86_OP_MEM and o.mem.base == x.X86_REG_RIP
                         for o in at.operands)), "operand boundary")
        if fields is None:
            dest = at.address + at.size + struct.unpack("<i", at.bytes[-4:])[0]
        else:
            require(pos in refs and refs[pos][1:3] == [kind, -4], "relocation kind or offset")
            used.add(pos)
            dest = refs[pos][3]
        row = (i.address-base, at.address-base, kind, dest)
        (locations if kind == 2 else calls).append(row)
    require(used == refs.keys() and len(calls) == 65 and len(locations) == 4, "operand census")
    return calls, locations


def location_copies(image, record):
    data, path = bytes.fromhex(record[0]), record[1].encode()
    require(len(data) == 24 and data[:8] == bytes(8) and
            struct.unpack_from("<Q", data, 8)[0] == len(path) > 0, "Location record")
    section = image.secs[".data.rel.ro"]
    pool = image.data[section["offset"]:section["offset"]+section["size"]]
    matches, cursor = [], 0
    while (at := pool.find(data[8:], cursor)) >= 0:
        cursor = at + 1
        dest = section["address"] + at - 8
        if at < 8 or dest % 8 or dest not in image.slots:
            continue
        addr = int(image.slots[dest], 16)
        ro = image.secs[".rodata"]
        if ro["address"] <= addr <= ro["address"] + ro["size"] - len(path):
            off = image._offset(".rodata", addr)
            if image.data[off:off+len(path)] == path:
                matches.append(dest)
    return matches


def cleanup(ins, frame, calls):
    """Enumerate call ordinals from each landing pad up to resume or abort."""
    base = next(iter(ins))
    order = {base + row[0]: idx for idx, row in enumerate(calls, 1)}

    def walk(pc, seen):
        require(pc in ins and pc not in seen, "cleanup path")
        i = ins[pc]
        seen = seen | {pc}
        if i.mnemonic == "jmp":
            return walk(i.operands[0].imm, seen)
        following = pc + i.size
        if i.mnemonic == "je":
            return [walk(i.operands[0].imm, seen), walk(following, seen)]
        require(not i.group(cs.CS_GRP_JUMP) and i.mnemonic not in ("ret", "ud2"), "cleanup branch")
        if pc in order:
            ordinal = order[pc]
            if ordinal >= 63:
                return [ordinal]
            return [ordinal, *walk(following, seen)]
        return walk(following, seen)

    paths = []
    for off, *_ in calls:
        sites = [(landing, action) for pos, length, landing, action in frame["sites"]
                 if pos <= off < pos+length]
        require(len(sites) <= 1, "overlapping LSDA sites")
        if not sites:
            paths.append(None)
        else:
            landing, action = sites[0]
            paths.append([action, walk(base+landing, set()) if landing else []])
    return paths


def replacement(ins, frame, calls):
    """Prove the extra landing-pad equality edge cannot be taken at call 48."""
    entries, pred = FLOW["graph"](SimpleNamespace(frame=lambda _: frame), list(ins.values()), {})
    pc = START + calls[47][0]
    require(pc == START+0x1583 and calls[47][3] == calls[60][3] == 0x292f7f0, "replacement drop")
    # Walk backwards to the incoming tag test. Every instruction has just
    # one reachable predecessor, with no alternative landing-pad entry.
    while pc != START+0x14ea:
        require(START+0x14ea < pc <= START+0x1583 and pc not in entries and len(pred[pc]) == 1,
                "replacement predecessor")
        parent, = pred[pc]
        i = ins[parent]
        require(parent+i.size == pc and not any(i.reg_name(r) in FLOW["aliases"]("rbx")
                                                for r in i.regs_access()[1]), "replacement tag write")
        pc = parent

    def check(offset, text):
        i = ins[START+offset]
        require(i.mnemonic + " " + i.op_str == text, "replacement " + text)

    check(0x14ea, "cmp rbx, 0x86")
    check(0x14f1, "je 0x28b03ed")
    check(0x1512, "mov qword ptr [rsp + 0x660], rbx")
    check(0x1578, "mov r13, rbx")
    check(0x157b, "lea rdi, [rsp + 0x230]")
    landing, = [pad for off, length, pad, action in frame["sites"]
                if off <= 0x1583 < off+length and action == 0]
    require(landing == 0x1774, "replacement landing pad")
    check(0x1774, "mov rbx, rax")
    check(0x1777, "jmp 0x28b1a75")
    check(0x17c5, "cmp r13, 0x86")
    check(0x17cc, "je 0x28b1a8b")
    check(0x17ce, "lea rdi, [rsp + 0x660]")


def siblings(image, copies):
    """Check whether both flanking digest-tracker copies choose the same Locations."""
    selected = []
    for start in (0x28aeac0, 0x28b2f10):
        data = image.body(start, image.fdes[start]["end"]-start)
        places = [FLOW["ip_ref"](i) for i in decode(data, start).values()
                  if i.mnemonic == "lea" and i.operands[1].mem.base == x.X86_REG_RIP]
        require(len(places) == 4 and all(any(x in c for c in copies.values()) for x in places),
                "sibling Locations")
        selected.append(places)
    require(selected[0] == selected[1], "sibling disagreement")
    return selected[0]


def report(image, obj):
    require(image.fdes[START]["end"] == END, "extent")
    body, raw = image.body(START, END-START), bytes.fromhex(obj["body"])
    fields_for(raw, obj["fields"])
    frame, probe = image.frame(START), obj["frame"]
    target_frame = json.loads(json.dumps({k: frame[k] for k in uc.FIELDS}, default=bytes.hex))
    frame_diff = [k for k in uc.FIELDS if probe[k] != target_frame[k]]
    require(frame_diff == ["range", "cfa", "lsda"], "unexpected frame difference")
    require(probe["sites"] == obj["sites"], "compiler sites")
    target, compiled = decode(body, START), decode(raw)
    require(len(target) == 1246 and len(compiled) == 1254 and probe["range"] == len(raw) == 6201,
            "tracker size")
    calls, data = sequence(target, frame)
    other, refs = sequence(compiled, probe, obj["fields"])
    TRACKER["imports"](image)
    existing = json.loads((HERE / "records.json").read_bytes())["candidate"]["calls"]
    rows = []
    for a, b, expected in zip(calls, other, existing, strict=True):
        pc, load, kind, addr = a
        off, source, form, name = b
        require(kind == form and [pc, off, hex(addr), name] ==
                [expected[i] for i in (0, 2, 4, 5)], "call or reaching definition")
        if pc != load or off != source:
            rows.append([hex(pc), hex(load), hex(off), hex(source), hex(addr)])
    require([r[3] for r in calls[-3:]] == [0x63f0a50, 0x64df4c0, 0x64df4c0], "terminal calls")
    copies = {key: location_copies(image, rec) for key, rec in obj["locations"].items()}
    objects = []
    for (pc, _, _, addr), (off, _, _, key) in zip(data, refs, strict=True):
        require(addr in copies[key], "Location mismatch")
        objects.append([hex(pc), hex(off), hex(addr), key])
    require(len(copies) == 3 and set(copies) == {r[3] for r in refs}, "Location census")
    target_paths, probe_paths = cleanup(target, frame, calls), cleanup(compiled, probe, other)
    require(siblings(image, copies) == [r[3] for r in data], "Location placement")
    replacement(target, frame, calls)
    require(target_paths[47] == [0, [[62, 63], [61, 62, 63]]], "conditional replacement")
    reduced = target_paths.copy()
    reduced[47] = [0, target_paths[47][1][1]]
    require(reduced == probe_paths, "cleanup call sequences")
    return dict(start=hex(START), end=hex(END), target=SHA, body_sha256=sha256(body).hexdigest(),
                probe_sha256=sha256(raw).hexdigest(), register_calls=rows,
                locations=objects, copies={k: list(map(hex, v)) for k, v in copies.items()},
                frame_diff=frame_diff, target_frame=target_frame,
                target_sites=[list(r) for r in frame["sites"]], target_paths=target_paths, probe_paths=probe_paths,
                different_paths=[i for i, (a, b) in enumerate(zip(target_paths, probe_paths, strict=True), 1)
                                 if a != b])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    data = (ROOT / uc.TARGET).read_bytes()
    require(sha256(data).hexdigest() == SHA, "wrong target")
    obj = json.loads((HERE / "ordered.json").read_bytes())
    metadata = json.loads((HERE / "metadata.json").read_bytes())
    if args.rebuild:
        build = runpy.run_path(str(HERE / "build.py"))
        outer, = [s for s in obj["helpers"] if "13drop_in_place" in s and s.endswith("16VoteGlobalActionEBK_")]
        inner = outer.removeprefix(".text.").replace("16VoteGlobalAction", "21ValidatorL1VoteAction")
        for _ in range(2):
            evidence = {}
            require(build["compile_case"](ROOT, True, inner, evidence=evidence) == obj, "compiler drift")
            require(json.loads(json.dumps(evidence)) == metadata, "metadata drift")
        print("two clean ordered builds verified")
    result = report(uc.Image(data, uc.TARGET_NAMES), obj | metadata)
    require(result == json.loads((HERE / "cleanup.json").read_bytes()), "comparison drift")
    print(SHA, uc.TARGET)
    print("0x28b02b0..0x28b1aa9 partial, 6137 target bytes vs 6201 probe bytes")
    print("65 calls, 8 register calls in target and 5 in probe, 4 Location operands")
    print("64/65 cleanup paths agree structurally, call 48 agrees after the replacement tag test")


if __name__ == "__main__":
    main()
