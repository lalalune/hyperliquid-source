"""RE-010 #3919. Compare static definitions on acyclic clone paths. No code execution."""
from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import handoff as route
import argparse
import json
import shutil
import struct
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, CS_OP_IMM, CS_OP_REG

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / "research/work-items"
spec = spec_from_file_location("flush", PACKETS / "RE-010-i3919-exchange-flush-cleanup/census.py")
flush = module_from_spec(spec)
spec.loader.exec_module(flush)
c, event, require = flush.c, flush.event, flush.require
ROUTES = [
    (0x296cfa0, 296, 0x2429a70, flush.SPOT, 0x241af91),
    (0x296d3c0, 288, 0x2428f90, flush.PERP, 0x241a209),
]
CALLS = [(9, "_rjem_malloc", 0x64df480), (9, "memcpy", 0x64df508)] * 2 + [
    (9, "raw_vec12handle_error", 0x64df498)] * 2 + [flush.FREE, event.RESUME]
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0}


def build(out, probe):
    # Reuse the complete STT_FUNC and CFI reader with this probe's symbol set.
    names = {296: "change_a", 288: "change_b", 0x296cfa0: "spot", 0x296d3c0: "perp", 0x2429a70: "ptr112drop_in_place",
             0x2428f90: "ptr84drop_in_place", flush.SPOT: "ptr101drop_in_place",
             flush.PERP: "ptr73drop_in_place"}
    old = flush.NAMES, flush.FIELDS
    try:
        flush.NAMES = flush.FIELDS = names
        funcs, frames = flush.build(out, probe)
        return funcs, frames, prefixes(out, funcs)
    finally:
        flush.NAMES, flush.FIELDS = old


def prefixes(out, funcs):
    result = {}
    for obj in sorted((out/"release/deps").glob("exch.exch.*rcgu.o")):
        with obj.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym.name not in ("absent_a", "absent_b", "absent_plain", "plain") or not sym["st_size"]:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
                        sym["st_size"] == sec.data_size and sym.name not in result, "prefix control")
                if sym.name == "plain":
                    ops = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                            table.get_symbol(r["r_info_sym"]).name)
                           for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations()]
                    require((sec.data(), ops) == funcs[0x296d3c0][1:], "plain clone control")
                    result["plain"] = dict(body_hash=c.digest(sec.data()), operands=ops)
                    continue
                require(elf.get_section_by_name(".rela"+sec.name) is None, "constant result")
                code = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(sec.data(), 0))
                store = "qword ptr [rdi + 0x30], 3" if sym.name == "absent_plain" else "qword ptr [rdi], 2"
                require([(i.mnemonic, i.op_str) for i in code] ==
                        [("mov", "rax, rdi"), ("mov", store), ("ret", "")] and
                        code[-1].address+1 == sec.data_size, "absent pair")
                result[sym.name] = dict(body=sec.data().hex(), store=store)
    require(len(result) == 4, "prefix symbols")
    return result


def handoff(im, start, stride, pair, model, linked):
    spot = stride == 296
    if spot:
        begin, end, skip = 0x241a9c6, 0x241abd0, 0x241ac9a
        anchors = [0x241a48f, 0x241aea5]
        anchor = "r13, [rsp + 0x7f0]"
        dest, lookup = 0x3c10000, 0x3c118e0
    else:
        begin, end, skip = 0x2419ca3, 0x2419eeb, 0x2419fb5
        anchors = [0x2419c39]
        anchor = "rbx, [rsp + 0x918]"
        dest, lookup = 0x44896f0, 0x448a370

    def read(lo, hi):
        return im.blob[im.offset(lo):im.offset(hi)]

    for a in anchors:
        i, = route.decode(read(a,a+8), a)
        require(i.mnemonic == "lea" and i.op_str == anchor, "loop register")
    blob = read(begin, end)
    symbol, body, ops = model
    n = 2*stride
    expected = list(range(n))+list(range(n+8,n+16))+list(range(n,n+8))+list(range(n+16,n+53))

    def compare(original, source):
        labels, data = route.transfer(original, begin, stride, start, skip, canonical)
        require(labels == route.compiled(source, ops, n) == expected, "record definitions")
        return data

    data = compare(blob, body)
    slot = data["slot"]
    require(im.relative()[slot] == dest and im.relative()[slot+8] == lookup, "update and query slots")
    follow = read(skip, 0x241acb5 if spot else 0x2419fce)
    code = route.decode(follow, skip)
    require([i.mnemonic for i in code] == ["mov", "mov", "lea", "call"] and
            code[0].op_str == ("rsi, qword ptr [rsp + 0xdc8]" if spot else "rsi, qword ptr [rsp + 0xb58]") and
            code[1].op_str == ("rdi, qword ptr [rsp + 0x28]" if spot else "rdi, r13") and
            code[2].op_str == ("rdx, [rsp + 0x110]" if spot else "rdx, [rsp + 0xc0]") and
            code[-1].bytes[:2] == b"\xff\x15" and
            skip+len(follow)+code[-1].operands[0].mem.disp == slot+8, "query join")
    inline = read(end, skip)
    releases = route.cleanup(inline, end, data["buffer"], stride)
    other = route.cleanup(read(pair, pair+185), pair, 0, stride, True)
    require([x[0] for x in releases] == [x[0] for x in other], "release sequence")
    words = {out[:8] for _, _, out in linked}
    require(words == ({literal(0),literal(1)} if spot else {tags("input",8)}), "clone prefix")

    def change(raw, offset):
        return raw[:offset]+bytes([raw[offset]^1])+raw[offset+1:]

    # Shift the last pair-tail source, change the branch value, shuffle,
    # first free bypass and final allocator slot, one operand at a time.
    code = route.decode(blob, begin)
    copy = data["copies"][-1][0]
    lea, = [i for i in code if i.address+i.size == copy]
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rsi,"), "copy source")
    rejects(lambda: compare(change(blob, lea.address-begin+lea.disp_offset), body))
    cmp, = [i for i in code if i.mnemonic == "cmp"]
    rejects(lambda: compare(change(blob, cmp.address-begin+cmp.imm_offset), body))
    shuffle, = [i for i in route.decode(body,0) if i.mnemonic == "pshufd"]
    rejects(lambda: compare(blob, change(body, shuffle.address+shuffle.imm_offset)))
    jo, = [i for i in route.decode(inline,end) if i.mnemonic == "jo"]
    for off in (jo.address-end+jo.imm_offset, len(inline)-4):
        rejects(lambda: route.cleanup(change(inline, off), end, data["buffer"], stride))
    print(hex(start), symbol, len(body), "B probe", len(expected), "byte origins agree",
          "update", hex(dest), "free offsets", [x[0] for x in releases], "join", hex(lookup))
    return dict(**data, anchors=anchors, begin=begin, end=end, body=blob.hex(), cleanup=inline.hex(),
                releases=releases, pair_releases=other, query=follow.hex(), destination=im.exact_fde(dest),
                lookup=im.exact_fde(lookup), symbol=symbol, source=body.hex(), ops=ops, compared=len(expected))


def canonical(reg):
    for group in ("rax eax ax al", "rbx ebx bx bl", "rcx ecx cx cl", "rdx edx dx dl",
                  "rsi esi si sil", "rdi edi di dil", "rbp ebp bp bpl"):
        if reg in group.split():
            return group[:3]
    return reg.rstrip("bdw") if reg.startswith("r") else reg


def tags(label, size=8):
    return tuple((label, i) for i in range(size))


def literal(n, size=8):
    return tuple((n >> (8*i)) & 255 for i in range(size))


def failure_pad(ins, sites, stride, regs, stack, effects, object_code):
    # The LSDA check binds this entry to the second handle_error call.
    pad = sites[5]+8
    tail = [i for pc, i in ins.items() if pc >= pad]
    require(tail[0].address == pad and tail[-3].address == sites[6] and
            tail[-1].address == sites[7], "pad calls")
    branch = next(i for i in tail if i.mnemonic == "je")
    require(branch.operands[0].imm == tail[-2].address, "skip free")
    code = [i.mnemonic if i.mnemonic in ("call", "je") else i.mnemonic+" "+i.op_str for i in tail]
    if object_code:
        spill = 0x20 if stride == 296 else 0x18
        capacity = regs["r15"]
        head = ["lea rax, [r15*2]", "test rax, rax", "je", "shl r15, 5",
                f"mov rdi, qword ptr [rsp + {spill:#x}]", "mov rsi, r15"]
    else:
        spill = 0x28
        capacity = tuple(stack[i] for i in range(8))
        head = ["mov rax, qword ptr [rsp]", "lea rax, [rax*2]", "test rax, rax", "je",
                "mov rsi, qword ptr [rsp]", "shl rsi, 5", "mov rdi, qword ptr [rsp + 0x28]"]
    require(code == ["mov rbx, rax", *head, "xor edx, edx", "call", "mov rdi, rbx", "call"],
            "cleanup arguments and resume")
    length = tags("input", stride)[stride-88:stride-80]
    if len(effects) == 3:
        require(capacity == length and tuple(stack[i] for i in range(spill,spill+8)) ==
                tags("allocation0"), "outer allocation ownership")
        return "release"
    require(len(effects) == 1 and capacity in (literal(1 << 63), length), "skip capacity")
    return "absent" if capacity == literal(1 << 63) else "empty"


def static_paths(blob, stride, start, ops=None, failures=None):
    # Label source bytes, constants, shifts and allocation sites. Stack references
    # are local definitions. No memory contents, inputs or branch outcomes are supplied.
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(blob, 0)}
    require(sum(i.size for i in ins.values()) == len(blob), "instruction extent")
    calls = [i for i in ins.values() if i.mnemonic == "call"]
    require(len(calls) == len(CALLS), "call count")
    sites = {}
    for index, (inst, (kind, symbol, dest)) in enumerate(zip(calls, CALLS)):
        offset = inst.address + inst.size - 4
        require(inst.bytes[:-4] == (b"\xe8" if kind == 4 else b"\xff\x15"), "call kind")
        val, = struct.unpack_from("<i", blob, offset)
        if ops is None:
            require(start + offset + 4 + val == dest, "target binding")
        else:
            o, k, add, name = ops[index]
            require((o, k, add, val) == (offset, kind, -4, 0) and symbol in name, "source binding")
        sites[inst.address] = index

    require(ins[0x17].mnemonic == "lea" and
            all(ins[i].mnemonic == "mov" for i in (0x11, 0x14, 0x1e)), "cursor operations")
    require(ins[0x17].op_str == f"rax, [rbp + {stride:#x}]" and
            ins[0x14].op_str == "rbp, qword ptr [rsi]" and
            ins[0x1e].op_str == "qword ptr [rsi], rax" and ins[0x11].op_str == "rbx, rdi", "cursor")
    inputs = tags("input", stride)
    ordered = list(sites)
    paths = []
    todo = [(0x21, {}, {}, {}, (), (), None, frozenset())]
    while todo:
        pc, regs, stack, out, conditions, effects, flags, seen = todo.pop()
        while True:
            require(pc not in seen, "cycle")
            seen = seen | {pc}
            inst = ins[pc]
            pc += inst.size
            op, args = inst.mnemonic, inst.operands

            def reg(index):
                return canonical(inst.reg_name(index))

            def memory(arg):
                base = reg(arg.mem.base)
                require(not arg.mem.index, "indexed move")
                disp = arg.mem.disp
                if base == "rax" and regs.get("rax") == tags("outer_addr"):
                    return "rbp", stride-72+disp
                return base, disp

            def read(arg):
                if arg.type == CS_OP_IMM:
                    return literal(arg.imm, arg.size)
                if arg.type == CS_OP_REG:
                    return regs.get(reg(arg.reg), (None,)*arg.size)[:arg.size]
                require(arg.type == CS_OP_MEM, "operand")
                base, off = memory(arg)
                if base == "rbp":
                    require(0 <= off <= stride-arg.size, "input bounds")
                    return inputs[off:off+arg.size]
                require(base == "rsp", "load base")
                return tuple(stack.get(i) for i in range(off, off+arg.size))

            def write(arg, data):
                require(len(data) == arg.size, "move width")
                if arg.type == CS_OP_REG:
                    key = reg(arg.reg)
                    if len(data) == 4:
                        data += literal(0, 4)
                    elif len(data) < 4:
                        data += regs.get(key, (None,)*8)[len(data):]
                    regs[key] = data
                else:
                    base, off = memory(arg)
                    require(base == "rsp" or (base == "rbx" and 0 <= off <= stride-arg.size), "store")
                    (stack if base == "rsp" else out).update(enumerate(data, off))

            if op in ("mov", "movaps", "movups", "movabs"):
                write(args[0], read(args[1]))
            elif op == "xor":
                require(args[0].reg == args[1].reg, "zero")
                write(args[0], literal(0, args[0].size))
            elif op == "lea":
                require(memory(args[1]) == ("rbp", stride-72), "address reference")
                write(args[0], tags("outer_addr"))
            elif op == "shl":
                write(args[0], tags(("scale", read(args[0]), args[1].imm)))
            elif op in ("test", "cmp"):
                flags = (op, read(args[0]), read(args[1]))
            elif op.startswith("j"):
                target = args[0].imm
                if op == "jmp":
                    pc = target
                else:
                    require(flags is not None, "condition")
                    todo.append((target, regs.copy(), stack.copy(), out.copy(),
                                 conditions+((flags, op, True),), effects, None, seen))
                    conditions += ((flags, op, False),)
                    flags = None
            elif op == "call":
                index = sites[inst.address]
                if index >= 4:
                    require(index in (4, 5), "non-returning path")
                    attempt = index-4
                    kind, align, size = effects[-1][0], regs["rdi"], regs["rsi"]
                    length = stride-(88 if not attempt else 184)
                    value = tags("allocation"+str(attempt))
                    require(conditions[-1] == (("test", value, value), "je", True) and
                            kind == 2*attempt and align == literal(8) and size == effects[-1][1] ==
                            tags(("scale", inputs[length:length+8], 5)), "error site and layout")
                    action = ("first" if not attempt else
                              failure_pad(ins, ordered, stride, regs, stack, effects, ops is not None))
                    if failures is not None:
                        failures.append((conditions, effects, action))
                    break
                params = ("rdi",) if index % 2 == 0 else ("rdi", "rsi", "rdx")
                effects += ((index, *(regs[r] for r in params)),)
                for r in list(regs):
                    if r not in ("r12", "r13", "r14", "r15", "rbp", "rbx"):
                        del regs[r]
                regs["rax"] = tags("allocation"+str(index//2)) if index%2 == 0 else effects[-1][1]
                flags = None
            elif op == "ret":
                paths.append((conditions, effects, tuple(out.get(i) for i in range(stride))))
                break
            else:
                require(op == "pop" or (op == "add" and inst.op_str.startswith("rsp,")), "instruction "+op)
    return paths, list(sites)


def active(out, stride):
    # Return only bytes initialized for the observed variant. The option
    # discriminator remains visible even when its payload is absent.
    shift = stride - 296
    live = set()
    def include(off, n):
        live.update(range(shift+off, shift+off+n))

    inputs = tags("input", stride)
    if stride == 296:
        include(0, 8)
        require(out[:8] in (literal(0), literal(1)), "spot tag")
        if out[0]:
            include(8, 16)
    else:
        include(8, 16)
    include(24, 32)
    include(56, 8)
    layer = out[56+shift]
    require(layer in (0, 1, 2) and out[56+shift:64+shift] == literal(layer), "nested tag")
    if layer != 2:
        if layer == 1:
            include(64, 28)
        include(152, 40)
    state = []
    for i, off in enumerate((192, 96)):
        if i and layer == 2:
            state.append("no layer")
            continue
        pos = off+shift
        include(off, 8)
        if out[pos:pos+8] == literal(1 << 63):
            state.append("absent")
            continue
        include(off+8, 44)
        length = inputs[pos+16:pos+24]
        require(out[pos:pos+8] == out[pos+16:pos+24] == length, "capacity and length")
        ptr = out[pos+8:pos+16]
        require(ptr in (literal(8), tags("allocation"+str(i))), "cloned pointer")
        state.append("empty" if ptr == literal(8) else "allocated")
    include(248, 29)
    tag = out[276+shift]
    require(tag in (0, 1), "suffix")
    if tag:
        include(277, 16)
    require(all(out[i] is not None for i in live), "unknown active definition")
    return tuple((i, out[i]) for i in sorted(live)), (out[0] if not shift else "-", tag, layer, *state)


def compare_paths(a, b, stride):
    expected = 84 if stride == 296 else 42
    require(len(a) == len(b) == expected, "normal paths")
    stats, seen, different = Counter(), set(), set()
    distinct_guards = set()
    for (g, calls, out), (h, other, src) in zip(a, b):
        require(g == h and calls == other, "guard or call definitions")
        require(all(None not in v for (op, l, r), _, _ in g for v in (l, r)), "unknown condition")
        live, state = active(out, stride)
        require((live, state) == active(src, stride), "live bytes")
        distinct_guards.add(g)
        seen.add(state)
        stats[len(calls)//2] += 1
        different.update(i for i, (x,y) in enumerate(zip(out, src)) if x != y)
        expected_calls = []
        inputs = tags("input", stride)
        for i, off in enumerate((stride-104, stride-200)):
            if state[3+i] == "allocated":
                scale = tags(("scale", inputs[off+16:off+24], 5))
                expected_calls += [(2*i, scale),
                                   (2*i+1, tags("allocation"+str(i)), inputs[off+8:off+16], scale)]
        require(calls == tuple(expected_calls), "row copy arguments")
    require(len(seen) == len(distinct_guards) == expected, "variant coverage")
    print(stride, "paths", len(seen), "allocation counts", sorted(stats.items()), "inactive differences", sorted(different))
    return dict(paths=len(seen), allocation_counts=stats, inactive_differences=sorted(different))


def landing(table, sites, n):
    raw, actions = c.decode(table)
    start, width, pad, action = actions[1]
    require(actions == [[0,start,0,0], [start,14,start+16,0], [start+14,n-start-14,0,0]]
            and sites[4] < start and sites[5] == start+8 and pad < sites[6] < sites[7], "cleanup")
    return dict(raw=raw, actions=actions)


def rejects(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("accepted corruption")



def unwind(im, parent, hand, pair, spot):
    """Trace the ownership change between the update and its two successors."""
    start = parent["row"]["start"]
    raw = bytes.fromhex(parent["lsda"])
    cursor = c.uleb(raw, 2, len(raw))[1]
    sites = c.decode(b"\xff\xff"+raw[cursor:])[1]
    if spot:
        update_pad, after_pad, join, stop = 0x241af3f, 0x241af7e, 0x241af89, 0x241af96
        query, post, dest = 0x241acaf, 0x241accf, 0x3c0dea0
        saved, state = "r12", "0x80"
        args = ["mov qword ptr [rsp + 0x50], rax", "mov qword ptr [rsp + 0x48], rdx",
                "mov rdi, qword ptr [rsp + 0x28]", "mov esi, r15d", "lea rdx, [rsp + 0xb78]"]
    else:
        update_pad, after_pad, join, stop = 0x241a1c0, 0x241a1f9, 0x241a201, 0x241a20e
        query, post, dest = 0x2419fc8, 0x2419fde, 0x4487910
        saved, state = "rbx", "0x38"
        args = ["mov r12, rax", "mov r14, rdx", "mov rdi, r13",
                "mov esi, dword ptr [rsp + 4]", "mov rdx, rbx"]
    update = hand["update"]
    source = hand["clones"][0][1]

    def read(lo, hi):
        return im.blob[im.offset(lo):im.offset(hi)]

    def coverage(table):
        found = []
        for site, pad in [(update,update_pad), (query,after_pad), (post,after_pad)]:
            row, = [r for r in table if start+r[0] <= site < start+r[0]+r[1]]
            require(site+6 <= start+row[0]+row[1] and row[2:] == [pad-start,0], "unwind owner")
            found.append(row)
        require(found[1] == found[2], "shared coverage")
        return found

    rows = coverage(sites)
    pad = read(update_pad, update_pad+26 if spot else update_pad+23)
    tail = read(after_pad,stop)
    next_call = read(query+6,post+6)
    slot = hand["slot"]+16
    require(im.relative()[slot] == dest, "post-query destination")

    def validate(first, last, following):
        def strings(code):
            return [i.mnemonic+" "+i.op_str for i in code]

        save = [f"mov {saved}, rax", f"mov qword ptr [rsp + {state}], rbp"]
        a = route.decode(first,update_pad)
        b = route.decode(last,after_pad)
        q = route.decode(following,query+6)
        require(strings(a) == save+[f"lea rdi, [rsp + {hand['buffer']:#x}]",
                                    f"call {pair:#x}", f"jmp {join:#x}"], "update cleanup")
        require(b[2].address == join and strings(b) == save+[f"lea rdi, [rsp + {source:#x}]",
                                                            f"call {pair:#x}"], "original cleanup")
        require(strings(q[:-1]) == args and q[-1].address == post and q[-1].bytes[:2] == b"\xff\x15"
                and post+6+q[-1].operands[0].mem.disp == slot, "post-query call")

    validate(pad,tail,next_call)

    def flip(data, off):
        result = bytearray(data)
        result[off] ^= 1
        return bytes(result)

    changed = [r.copy() for r in sites]
    changed[sites.index(rows[0])][2] = after_pad-start
    rejects(lambda: coverage(changed))
    rejects(lambda: validate(flip(pad,-1),tail,next_call))
    rejects(lambda: validate(pad,flip(tail,-9),next_call))
    rejects(lambda: validate(pad,tail,flip(next_call,-4)))
    print(hex(update), "unwind", hex(update_pad), "drops", hex(hand["buffer"]), "then", hex(source),
          hex(query), hex(post), "unwind", hex(after_pad), "drops", hex(source))
    return dict(coverage=rows, update_pad=update_pad, first=pad.hex(), after_pad=after_pad,
                original=tail.hex(), join=join, post=post, slot=slot, destination=im.exact_fde(dest),
                after_query=next_call.hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    rows = c.eh_frame_records(im.blob)[1]
    index = {r["start"]: r for r in rows}
    print("node115", c.TARGET)
    rel = im.relative()
    require(all(rel[k] == v for k,v in SLOTS.items()), "GOT")
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as stream:
        elf = c.ELFFile(stream)
        section = elf.get_section_by_name(".rela.dyn")
        item, = [r for r in section.iter_relocations() if r["r_offset"] == 0x64df508]
        symbol = elf.get_section(section["sh_link"]).get_symbol(item["r_info_sym"])
        require((item["r_info_type"], item["r_addend"], symbol.name) == (6, 0, "memcpy"), "memcpy slot")
    doc = dict(target_sha256=c.TARGET, callers=flush.callers(im, rows), slots=SLOTS, routes=[])
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        probe = d/"probe"
        shutil.copytree(HERE/"probe", probe)
        path = probe/"base/src/lib.rs"
        path.write_text(path.read_text().replace("../../../../", str(PACKETS)+"/"))
        funcs, frames, prefix = build(d/"a", probe)
        doc["prefix_controls"] = prefix
        require((funcs,frames,prefix) == build(d/"b", probe), "clean build drift")
    for start, stride, pair, sl, site in ROUTES:
        pos = im.offset(site)
        require(im.blob[pos] == 0xe8 and site+5+struct.unpack_from("<i", im.blob, pos+1)[0] == pair, "drop site")
        fields = {pair: [(o, *flush.FREE) for o in (39,85,121,173)]}
        p = event.check(im, pair, funcs, rows, fields, 16 if stride == 296 else 14)
        p.update(frames=flush.frame(im,index[pair],*frames[pair]), source=funcs[pair][1].hex(), site=site)
        archives = {}
        for addr in (sl, start):
            symbol, body, ops = funcs[addr]
            row = index[addr]
            original = im.blob[im.offset(addr):im.offset(row["end"])]
            require(len(body) != len(original), "review extents")
            source_cie, source_fde, lsda = frames[addr]
            target_fde = c.frame(im.blob, im.offset(row["fde"]), len(original)) if addr == start else None
            archives[addr] = dict(row=row, symbol=symbol, target=original.hex(), source=body.hex(),
                                  ops=ops, source_cie=source_cie.hex(), source_fde=source_fde.hex())
            print(hex(addr), symbol, len(body), "vs", len(original), "extent mismatch")
        left, right = [], []
        linked, t_sites = static_paths(original, stride, start, failures=left)
        compiled, s_sites = static_paths(body, stride, start, ops, right)
        counts = Counter(action for _, _, action in left)
        factor = 4 if stride == 296 else 2
        require(left == right and counts == {"first": factor, "absent": factor*2,
                                             "empty": factor*2, "release": factor*2}, "error paths")
        print(hex(start), "failure edges", sorted(counts.items()))
        # Mutate the error alignment, the free size and the saved pointer.
        for off in (t_sites[4]-7, t_sites[6]-8, t_sites[6]-3):
            bad = original[:off] + bytes([original[off]^1]) + original[off+1:]
            rejects(lambda: static_paths(bad, stride, start))
        stats = compare_paths(linked, compiled, stride)
        # Wrong cursor stride, allocator binding, row scale and a missing path.
        rejects(lambda: static_paths(original, 584-stride, start))
        corrupt = bytearray(original)
        corrupt[t_sites[0]+2] ^= 1
        rejects(lambda: static_paths(bytes(corrupt), stride, start))
        off = original.index(bytes.fromhex("49c1e405"))+3
        corrupt = original[:off]+b"\x04"+original[off+1:]
        rejects(lambda: compare_paths(static_paths(corrupt, stride, start)[0], compiled, stride))
        rejects(lambda: compare_paths(linked[:-1], compiled, stride))
        # Switch the origin of an active byte without changing branches or calls.
        g, effects, out = compiled[0]
        off = stride - 48
        changed = out[:off] + (("input", off+1),) + out[off+1:]
        rejects(lambda: compare_paths(linked, [(g, effects, changed), *compiled[1:]], stride))
        require(len(ops)==len(CALLS), "relocations")
        archives[start].update(failure_counts=counts, target_fde=target_fde.hex(), source_sites=s_sites, target_sites=t_sites,
                               target_lsda=landing(im.blob[im.offset(row["lsda"]):im.offset(row["lsda"])+20], t_sites, len(original)),
                               source_lsda=landing(lsda,s_sites,len(body)), calls=CALLS)
        hand = handoff(im, start, stride, pair, funcs[stride], linked)
        parent = doc["callers"][0x241a3c0 if stride == 296 else 0x2419810]
        exceptional = unwind(im, parent, hand, pair, stride == 296)
        doc["routes"].append(dict(pair=p, handoff=hand, exceptional=exceptional, comparisons=archives, stats=stats))
    data = json.dumps(doc, indent=2, sort_keys=True)+"\n"
    archive = HERE/"records.json"
    if args.save:
        archive.write_text(data)
    require(archive.read_text()==data, "archive")
    print("Two clean builds agree. Five clone, three error and five handoff and four unwind controls per route rejected. No new byte windows.")


if __name__ == "__main__":
    main()
