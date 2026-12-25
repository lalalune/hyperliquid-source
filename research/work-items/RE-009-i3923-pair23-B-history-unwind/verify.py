"""#3923, RE-009. Trace normal and exceptional history replacement in node #115."""
import argparse
from collections import deque
from hashlib import sha256
import json
import mmap
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

sys.path.insert(0, "tools")
import unwind_compare_115 as uw

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = Path("research/work-items/RE-009-node115-part-abci-07-proof/publish.rs")
SOURCES = [SOURCE, Path("src/node115-base/src/l1_map.rs"),
           Path("research/work-items/RE-009-node115-abci-history-split-off/probe/alloc.rs")]
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "-Awarnings", "-Coverflow-checks=yes",
         "-Copt-level=3", "-Ccodegen-units=16", "-Clto=thin", "-Cllvm-args=-import-instr-limit=70",
         "--target=x86_64-unknown-linux-gnu", "--emit=obj"]
LIVE = 0x2D25620
REPLAY = (0x5A07EC0, 0x5A08720)
RAW, LINK = 0x400, 0x3E0
WRAP = {RAW: 0x5A03FA0, LINK: 0x5A046F0}
INSERT = {RAW: 0x4DD45C0, LINK: 0x4DCE8B0}
RESUME = 0x63F0A50
LARGE = 1 << 63
# (context offset, replacement kind, producer call, producer VA, old drop/step call, old helper VA).
SITES = {LIVE: [
    (RAW, "collect", 0x2D25821, 0x235C070, 0x2D258B6, 0x2444FA0),
    (RAW, "promote", 0x2D25989, 0x23B34D0, 0x2D25B06, 0x2444FA0),
    (RAW, "split", 0x2D261DD, 0x2DD1B80, 0x2D26200, 0x24738F0),
    (LINK, "collect", 0x2D265FC, 0x237BED0, 0x2D26686, 0x2444FA0),
    (LINK, "promote", 0x2D2673F, 0x23A9160, 0x2D268A6, 0x2444FA0),
    (LINK, "split", 0x2D26F21, 0x2DD0B50, 0x2D26F46, 0x24738F0),
]}
for offset, collect, promote, split in ((RAW, 0x5B74F20, 0x515AA50, 0x4DE5AD0),
                                         (LINK, 0x5B9B710, 0x5164AC0, 0x4DE4A60)):
    ins, wrap = INSERT[offset], WRAP[offset]
    SITES[ins] = [(offset, "collect", ins+0xC9, collect, ins+0x146, 0x51E06D0),
                  (offset, "promote", ins+0x1E1, promote, ins+0x2F6, 0x51E06D0)]
    SITES[wrap] = [(offset, "split", wrap+0x6AA, split, wrap+0x6BB, 0x5248D30)]

CS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
CS.detail = True


def check(ok, text):
    if not ok:
        raise ValueError(text)


def digest(blob):
    return sha256(blob).hexdigest()


def decode(start, buf):
    ins = {i.address: i for i in CS.disasm(buf, start)}
    check(sum(i.size for i in ins.values()) == len(buf), "incomplete disassembly")
    for i in ins.values():
        if i.mnemonic.startswith("j"):
            check(i.operands[0].type == X86_OP_IMM and i.operands[0].imm in ins, "branch")
    return ins


def target(i):
    check(i.mnemonic == "call", "expected call")
    op = i.operands[0]
    if op.type == X86_OP_IMM:
        return op.imm
    check(op.type == X86_OP_MEM and i.reg_name(op.mem.base) == "rip", "call mode")
    return i.address + i.size + op.mem.disp


def landing(start, frame, call):
    pc = call.address + call.size - 1 - start
    row, = [r for r in frame["sites"] if r[0] <= pc < r[0]+r[1]]
    check(row[2] and row[3] == 0, "expected cleanup pad")
    return start+row[2]


def reg(name):
    for x in "abcd":
        if name in (x+"l", x+"h", x+"x", "e"+x+"x"):
            return "r"+x+"x"
    for x in ("bp", "sp", "si", "di"):
        if name in (x, x+"l", "e"+x):
            return "r"+x
    if name.startswith("r") and name[1:-1].isdigit() and name[-1] in "dwb":
        return name[:-1]
    return name


def pointer(i, operand, state):
    mem = operand.mem
    base = state.get(i.reg_name(mem.base))
    if not mem.index and isinstance(base, tuple) and base[0] in ("ctx", "stack"):
        return base[0], base[1]+mem.disp


def transfer(i, before, producers, writes=None):
    """Abstract qword origins. Join by intersection. Stack frame based at post-prologue RSP."""
    state = before.copy()
    ops = i.operands
    if i.mnemonic == "call":
        state = {k: v for k, v in before.items() if isinstance(k, int)
                 or k in ("rbx", "rbp", "rsp", "r12", "r13", "r14", "r15")}
        if target(i) in (0x2444FA0, 0x51E06D0):
            # Discard both the drain scratch and mutable iterator in the old-owner loop.
            for key, width in (("rdi", 48), ("rsi", 72)):
                base = before.get(key)
                if isinstance(base, tuple) and base[0] == "stack":
                    for n in range(0, width, 8):
                        state.pop(base[1]+n, None)
        if i.address in producers:
            base = before.get("rdi")
            if isinstance(base, tuple) and base[0] == "stack":
                for n in range(4 if producers[i.address] == "split" else 3):
                    state[base[1] + 8*n] = f"{i.address:#x}[{n}]"
        return state
    for key in i.regs_access()[1]:
        state.pop(reg(i.reg_name(key)), None)
    if not ops:
        return state
    values = None
    if i.mnemonic in ("mov", "movabs", "movups", "movaps", "lea") and ops[0].size in (8, 16):
        src = ops[1]
        if src.type == X86_OP_REG:
            v = before.get(i.reg_name(src.reg))
            values = [v] if src.size == 8 else v
        elif src.type == X86_OP_IMM:
            values = [src.imm % (1 << 64)]
        elif src.type == X86_OP_MEM:
            address = pointer(i, src, before)
            if i.mnemonic == "lea":
                values = [address]
            elif address and address[0] == "stack":
                values = [before.get(address[1]+n) for n in range(0, src.size, 8)]
        if ops[0].type == X86_OP_REG and values and None not in values:
            state[i.reg_name(ops[0].reg)] = values[0] if len(values) == 1 else values
    if ops[0].type == X86_OP_MEM and (i.mnemonic.startswith("mov") or ops[0].access & cs.CS_AC_WRITE):
        address = pointer(i, ops[0], before)
        if address and address[0] == "stack":
            at = address[1]
            for k in list(state):
                if isinstance(k, int) and k < at+ops[0].size and at < k+8:
                    del state[k]
            for n, value in enumerate(values or []):
                if value is not None:
                    state[at+8*n] = value
        elif writes is not None:
            check(address and address[0] == "ctx" and values and None not in values,
                  f"unresolved store {i.address:#x}")
            for n, value in enumerate(values):
                offset = address[1]+8*n
                check(offset not in writes, "overlapping store")
                writes[offset] = value
    return state


def trace(start, ins, rows):
    # No stack adjustment on paths up to these calls. Ret exits are disjoint.
    prologue = list(ins.values())[:3 if start in WRAP.values() else 7]
    check(all(i.mnemonic == "push" for i in prologue[:-1]) and prologue[-1].mnemonic == "sub"
          and prologue[-1].op_str.startswith("rsp, "), "prologue")
    entry = prologue[-1].address+prologue[-1].size
    initial = {"rsp": ("stack", 0)}
    if start in WRAP.values():
        initial["rdi"] = ("ctx", rows[0][0])
    elif start in INSERT.values():
        initial["rsi"] = ("ctx", rows[0][0])
    else:
        initial["rsi"] = ("ctx", 0)
    producers = {r[2]: r[1] for r in rows}
    stop = max(r[4] for r in rows) if rows else start+0x3A7
    states = {entry: initial}
    todo = deque([entry])
    while todo:
        pc = todo.popleft()
        i = ins[pc]
        if pc > stop or i.mnemonic in ("ret", "ud2"):
            continue
        result = transfer(i, states[pc], producers)
        edges = [] if i.mnemonic == "jmp" else [pc+i.size]
        if i.mnemonic.startswith("j"):
            edges.append(i.operands[0].imm)
        for edge in edges:
            old = states.get(edge)
            new = result if old is None else {k: v for k, v in old.items() if result.get(k) == v}
            if old != new:
                states[edge] = new
                todo.append(edge)
    return states


def install(ins, pc, state, expected, normal):
    """Check the fallthrough leaving the old drain loop, or the LSDA continuation."""
    seen, writes = [], {}
    while len(writes) < 4:
        check(len(seen) < 20, "replacement missing")
        i = ins[pc]
        seen.append(hex(pc))
        if i.mnemonic == "jmp":
            pc = i.operands[0].imm
            continue
        if i.mnemonic.startswith("j"):
            check(normal and i.mnemonic == "jne" and i.operands[0].imm < pc, "drain backedge")
        else:
            check(i.mnemonic in ("mov", "movabs", "movups", "cmp"), f"unexpected {i.mnemonic}")
        state = transfer(i, state, {}, writes)
        pc += i.size
    check(writes == expected, f"wrong replacement {writes}")
    return seen, pc


def check_resume(ins, pc):
    # Follow cleanup successors to _Unwind_Resume, keeping successful-return edges of cleanup calls.
    todo, seen, end = [pc], set(), set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.operands and i.operands[0].type == X86_OP_MEM:
            check(not i.mnemonic.startswith("mov") and not i.operands[0].access & cs.CS_AC_WRITE,
                  "another direct store before resume")
        if i.mnemonic == "call":
            dst = target(i)
            if dst == RESUME:
                end.add(hex(pc))
                continue
            check(dst in (0x2E02160, 0x64DF4A0), "unexpected cleanup")
        if i.mnemonic.startswith("j"):
            todo.append(i.operands[0].imm)
        if i.mnemonic != "jmp":
            check(i.mnemonic != "ret", "unexpected cleanup return")
            todo.append(pc+i.size)
    check(end, "no unwind resume")
    return sorted(end)


def proof(start, ins, frame):
    rows = SITES.get(start, [])
    states = trace(start, ins, rows)
    if start in REPLAY:
        result = []
        for offset, rel in ((RAW, 0x125), (LINK, 0x3A7)):
            site = start+rel
            check(target(ins[site]) == WRAP[offset] and states[site].get("rdi") == ("ctx", offset),
                  "replay history argument")
            result.append([hex(site), hex(WRAP[offset]), hex(offset), hex(landing(start, frame, ins[site]))])
        return result
    if start in WRAP.values():
        offset = rows[0][0]
        check(target(ins[start+0x18]) == INSERT[offset] and states[start+0x18].get("rsi") == ("ctx", offset),
              "replay insert argument")
    records = []
    for off, kind, prod, ptarget, call, ctarget in rows:
        check(target(ins[prod]) == ptarget and target(ins[call]) == ctarget, "call binding")
        pad = landing(start, frame, ins[call])
        before = states[call]
        check(before.get("rsp") == ("stack", 0), "variable stack")
        args = states[prod]
        check(args.get("rdi", ("",))[0] == "stack", "producer destination")
        words = [f"{prod:#x}[{n}]" for n in range(4)]
        if kind == "collect":
            words = [words[0], words[1], 0, words[2]]
        elif kind == "promote":
            words = [LARGE, *words[:3]]
        else:
            check(args.get("rsi") == ("ctx", off), "split input")
        expected = {off+8*j: word for j, word in enumerate(words)}
        if kind == "split":
            check(before.get("rdi") == ("ctx", off+8), "old map drop argument")
        else:
            check(all(before.get(k, (None,))[0] == "stack" for k in ("rdi", "rsi")), "old drain scratch")
        state = transfer(ins[call], before, {})
        normal, _ = install(ins, call+ins[call].size, state, expected, True)
        unwind, after = install(ins, pad, state, expected, False)
        records.append(dict(map_offset=hex(off), kind=kind, producer=hex(prod), output=hex(args["rdi"][1]),
                            old_drop=hex(call), pad=hex(pad), words=words, normal=normal, unwind=unwind,
                            resume=check_resume(ins, after)))
    return records


def rejected(label, fn):
    try:
        fn()
    except ValueError as error:
        return [label, str(error)]
    raise ValueError(f"undetected change: {label}")


def controls(start, ins, frame, rows):
    """Run each mutation after authentication. Keep valid x86 encodings for changed stores."""
    states = trace(start, ins, SITES[start])
    results = []
    for row in rows:
        call = int(row["old_drop"], 16)
        state = transfer(ins[call], states[call], {})
        expected = {int(row["map_offset"], 16)+8*j: v for j, v in enumerate(row["words"])}
        for path in ("normal", "unwind"):
            pcs = [int(pc, 16) for pc in row[path]]
            i = next(ins[pc] for pc in pcs if ins[pc].operands[0].type == X86_OP_MEM
                     and ins[pc].mnemonic.startswith("mov") and ins[pc].disp_size)
            changed = bytearray(i.bytes)
            changed[i.disp_offset] ^= 8
            bad, = CS.disasm(bytes(changed), i.address)
            check(bad.size == i.size, "mutant extent")
            altered = {**ins, i.address: bad}
            results.append(rejected(f"{i.address:#x} {path} store displacement xor 8",
                                    lambda: install(altered, pcs[0], state, expected, path == "normal")))
        # Decode a new LSDA with the corresponding landing-pad offset changed, preserving ULEB width.
        lsda = bytearray(frame["lsda"])
        pos = 2
        if lsda[1] != uw.OMIT:
            _, pos = uw.uleb(lsda, pos, len(lsda))
        length, pos = uw.uleb(lsda, pos+1, len(lsda))
        limit = pos+length
        while pos < limit:
            off, pos = uw.uleb(lsda, pos, limit)
            size, pos = uw.uleb(lsda, pos, limit)
            field = pos
            _, pos = uw.uleb(lsda, pos, limit)
            _, pos = uw.uleb(lsda, pos, limit)
            if off <= call+ins[call].size-1-start < off+size:
                lsda[field] ^= 1
                break
        changed = uw.parse_lsda(bytes(lsda), 0, len(lsda), lambda *_: None)
        new = landing(start, changed, ins[call])

        def alternate():
            check(new in ins, "pad off instruction boundary")
            install(ins, new, state, expected, False)

        results.append(rejected(f"{call:#x} landing offset xor 1", alternate))
    return results


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([*FLAGS, "--out-dir", out, SOURCE], check=True)
        matches = []
        for obj in Path(out).glob("*.o"):
            o = uw.Object(obj.read_bytes())
            for names, section, at, size in o.functions():
                if names == ["publish"]:
                    body, fields = o.body(section, at, size)
                    relocs = [(pos-at, kind, o.symbol(sym), add)
                              for pos, (kind, sym, add) in sorted(o.relocations(section).items())
                              if at <= pos < at+size]
                    matches.append((body, fields, relocs, o.frame(section, at)))
        result, = matches
        return result


def compare(offset, ins, frame, buf, compiled):
    obj, fields, relocs, obj_frame = compiled
    start = WRAP[offset]
    check(len(obj) == len(buf) == 1868, "extent")
    check(uw.same_code(obj, fields, buf), "unmasked byte")
    check(uw.cause(obj_frame, frame) == "padding" and obj_frame["cfa"] == frame["cfa"]+bytes(4)
          and obj_frame["lsda"] == frame["lsda"] and len(frame["lsda"]) == 21, "unwind mismatch")
    wanted = ([("publish6insert17h", INSERT[offset])] + [("btree..map..Iter", 0x514DC20)]*7
              + [("publish..map..Iter", 0x4E2A530 if offset == RAW else 0x4E2A4E0)]*43
              + [("9split_off17h", 0x4DE5AD0 if offset == RAW else 0x4DE4A60),
                 ("BTreeMap", 0x5248D30), ("sdallocx", 0x64DF4A0), ("_Unwind_Resume", RESUME)])
    calls = [i for i in ins.values() if i.mnemonic == "call"]
    check(len(calls) == len(relocs) == len(fields) == len(wanted) == 55, "relocation count")
    bindings = []
    for i, (pos, kind, name, add), (token, dst), field in zip(calls, relocs, wanted, fields, strict=True):
        check((pos, 4) == field and pos == i.address+i.size-start-4 and target(i) == dst
              and token in name and add == -4 and kind == (9 if token == "sdallocx" else 4),
              "relocation mismatch")
        bindings.append([hex(i.address), pos, token, hex(dst)])
    differences = [n for n, (a, b) in enumerate(zip(obj, buf, strict=True)) if a != b]
    check(len(differences) == 218, "raw comparison count")
    return dict(calls=bindings, raw_differences=differences, raw_equal=len(buf)-len(differences),
                outside_relocations=len(buf)-4*len(fields), lsda_bytes=len(frame["lsda"]),
                extra_compiler_cfa_padding=4)


def save(name, data, write):
    if write:
        (HERE/name).write_bytes(data)
    else:
        check((HERE/name).read_bytes() == data, f"unexpected replay: {name}")


def encode(v):
    return json.dumps(v, sort_keys=True, indent=2, default=lambda b: b.hex()).encode()+b"\n"


def run(data, write):
    check(digest(data) == DIGEST, "wrong binary")
    print(HERE.name, "node #115", DIGEST)
    compiled = build()
    check(compiled == build(), "builds differ")
    obj, _, relocs, obj_frame = compiled
    save("publish.bin", obj, write)
    print("two identical Linux x86-64 publish builds", len(obj), digest(obj))
    image = uw.Image(data, uw.TARGET_NAMES)
    check(image.slots[0x64DF4A0] == "0x635de30", "deallocator slot")
    plt = subprocess.check_output(["objdump", "-d", "--start-address=0x63f0a50",
                                   "--stop-address=0x63f0a60", NODE], text=True)
    check("63f0a50 <_Unwind_Resume@plt>" in plt, "resume slot")
    records = dict(node=DIGEST, inputs={str(p): digest(p.read_bytes()) for p in SOURCES},
                   flags=FLAGS, publish_sha256=digest(obj), publish_frame=obj_frame,
                   compiler_relocations=relocs, frames={}, comparisons={}, controls=[])
    for start in [*SITES, *REPLAY]:
        frame = image.frame(start)
        buf = image.body(start, frame["range"])
        ins = decode(start, buf)
        rows = proof(start, ins, frame)
        calls = {}
        for pc, i in ins.items():
            if i.mnemonic == "call":
                dst = target(i)
                calls[hex(pc)] = [hex(dst), image.slots.get(dst)]
        selected = {pc for pc, i in ins.items() if i.mnemonic == "call"}
        if start in SITES:
            for row in rows:
                selected.update(int(p, 16) for p in row["normal"] + row["unwind"])
        raw = {hex(pc): [ins[pc].bytes.hex(), ins[pc].mnemonic + " " + ins[pc].op_str]
               for pc in sorted(selected)}
        record = dict(frame=frame, body_sha256=digest(buf), instructions=len(ins), calls=calls, paths=rows,
                      selected_instructions=raw)
        records["frames"][hex(start)] = record
        if start in SITES:
            for _, _, _, producer, _, drop in SITES[start]:
                check(producer in image.fdes and drop in image.fdes, "helper extent")
            records["controls"].extend(controls(start, ins, frame, rows))
        if start in WRAP.values():
            offset = SITES[start][0][0]
            records["comparisons"][hex(start)] = compare(offset, ins, frame, buf, compiled)
            bad = bytearray(buf)
            bad[0x24] ^= 1
            records["controls"].append(rejected(f"{start:#x} threshold", lambda:
                compare(offset, ins, frame, bytes(bad), compiled)))
            bad_frame = {**frame, "lsda": frame["lsda"][:-1]+b"\x01"}
            records["controls"].append(rejected(f"{start:#x} table", lambda:
                compare(offset, ins, bad_frame, buf, compiled)))
        print(f"{start:#x} {len(buf)} bytes {len(ins)} instructions {len(frame['sites'])} LSDA ranges",
              f"{len(rows)} {'caller edges' if start in REPLAY else 'replacement pairs'}")
    save("records.json", encode(records), write)
    print("matched 12 normal/exceptional replacement pairs, 4 selector edges, 2 wrapper-to-insert calls")
    print("two wrapper comparisons, each 1650/1868 raw, 1648/1648 outside RELA, 21/21 LSDA, +4 CFA nops")
    print(len(records["controls"]), "corruption controls rejected, captured code never executed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        run(blob, args.record)
