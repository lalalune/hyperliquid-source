"""RE-009 #3910. Static register and memory transfers in node #115 Storage dependencies."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path("tools").resolve()))

import byte_progress
import unwind_compare_115 as uc
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_RIP, X86_REG_RSP

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True
RECORDS = HERE / "records.json"
HEX = lambda xs: [hex(x) for x in xs]
VOLATILE = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}


def require(test, reason):
    if not test:
        raise ValueError(reason)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def unique(seq, label):
    result = set(seq)
    require(len(result) == 1, f"{label}: {result}")
    return result.pop()


def register(ins, reg):
    name = ins.reg_name(reg)
    if not name:
        return None
    for group in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
        small = (group[0]+"l", group[0]+"h") if group.endswith("x") else (group+"l",)
        if name in ("r"+group, "e"+group, group, *small):
            return "r"+group
    if name.startswith("r") and name[1:2].isdigit():
        return name.rstrip("dwb")
    return name


def reg(ins, operand):
    require(operand.type == X86_OP_REG, "register")
    return register(ins, operand.reg)


def rip(ins):
    require(any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in ins.operands), "RIP load")
    return ins.address + ins.size + ins.disp


def indirect(ins):
    if ins.mnemonic not in ("call", "jmp"):
        return False
    op = ins.operands[0]
    return op.type == X86_OP_REG or op.type == X86_OP_MEM and op.mem.base != X86_REG_RIP


class Image:
    def __init__(self):
        self.elf = uc.load_target()
        require(sha(self.elf.data) == SHA, "wrong Linux x86-64 node")
        self.names = [n for n, _, _ in self.elf._symtab(".dynsym", ".dynstr")]
        self.reloc = {}
        for name in (".rela.dyn", ".rela.plt"):
            s = self.elf.secs[name]
            data = self.elf.data[s["offset"]:s["offset"] + s["size"]]
            for at, info, addend in struct.iter_unpack("<QQq", data):
                sym, kind = info >> 32, info & 0xffffffff
                require(at not in self.reloc, "multiple dynamic relocations")
                self.reloc[at] = (kind, self.names[sym], addend)

    def contains(self, section, a, n=1):
        s = self.elf.secs[section]
        return s["address"] <= a and a + n <= s["address"] + s["size"]

    def read(self, section, a, n):
        require(self.contains(section, a, n) and section not in (".bss", ".tbss"), "outside file-backed section")
        s = self.elf.secs[section]
        offset = s["offset"] + a - s["address"]
        return self.elf.data[offset:offset+n]

    def body(self, a):
        return self.elf.body(a, self.elf.fdes[a]["end"] - a)

    def relative(self, a):
        kind, symbol, target = self.reloc[a]
        require(kind == 8 and not symbol, f"{a:#x} does not have R_X86_64_RELATIVE")
        return target

    def decode(self, a):
        data = self.body(a)
        insns = list(CS.disasm(data, a))
        require(b"".join(i.bytes for i in insns) == data, f"partial instruction coverage {a:#x}")
        return insns


# The sparse Rust match tables without a local CMP/JA have separate data boundaries.
# The two 225-entry tables are adjacent to the 18-, 9- and 4-entry tables.
TAGS = {
    # Additional tables in the first-party callers used to witness task handles.
    0x6012a4: (4, "point wrapper state"),
    0x6012b4: (6, "point wrapper variant"),
    **{a: (4, "future state") for a in (0x6012fc, 0x60130c, 0x601254, 0x601264, 0x601274)},
    0x604944: (4, "task transition"),
    0x6ffd00: (225, "MessagePack marker"),
    0x7000cc: (225, "MessagePack marker"),
    0x700474: (4, "DbAccountInfo field"),
    0x944260: (9, "decode error"),
    0x944284: (5, "encode error"),
}


def table(img, seq, j, pcs):
    site = seq[j]
    if j < 3 or site.mnemonic != "jmp" or site.operands[0].type != X86_OP_REG:
        return
    if site.address == 0x2a0acee:
        require(seq[j-1].mnemonic == "mov" and seq[j-1].op_str == "qword ptr [rsp + 8], rdi",
                "range table store")
        j -= 1
    lea, load, add = seq[j-3:j]
    if [i.mnemonic for i in (lea, load, add)] != ["lea", "movsxd", "add"]:
        return
    base, output = reg(lea, lea.operands[0]), reg(site, site.operands[0])
    mem = load.operands[1]
    require(mem.type == X86_OP_MEM and mem.size == 4 and register(load, mem.mem.base) == base
            and mem.mem.scale == 4 and mem.mem.disp == 0, "signed offset load")
    index = register(load, mem.mem.index)
    require(reg(load, load.operands[0]) == output and [reg(add, o) for o in add.operands] == [output, base],
            "jump-table sum")
    addr = rip(lea)
    if addr in TAGS:
        count, bound = TAGS[addr]
        compare = None
    else:
        branch = next(i for i in reversed(seq[max(0,j-6):j-3]) if i.mnemonic == "ja")
        cmp = next(i for i in reversed(seq[max(0,j-11):j-3]) if i.mnemonic == "cmp")
        require(cmp.address < branch.address and reg(cmp, cmp.operands[0]) == index and
                cmp.operands[1].type == X86_OP_IMM, "unsigned table guard")
        require(all(i.mnemonic in ("lea", "mov", "ja") for i in seq[max(0,j-11):j-3]
                    if cmp.address < i.address), "guard flags")
        count, bound, compare = cmp.operands[1].imm + 1, "cmp/ja", HEX((cmp.address, branch.address))
    raw = img.read(".rodata", addr, 4*count)
    arms = [addr + rel for rel in struct.unpack(f"<{count}i", raw)]
    require(all(a in pcs for a in arms), f"{addr:#x} non-instruction table arm")
    return dict(base=hex(addr), bound=bound, guard=compare, index=index, count=count,
                instructions=HEX((lea.address, load.address, add.address)), sha256=sha(raw), arms=HEX(arms))


class Flow:
    """FDE-local CFG with direct branches, table arms and exception edges for protected calls."""
    def __init__(self, img, a, noreturn=()):
        self.img, self.a = img, a
        self.seq = img.decode(a)
        self.ins = {i.address: i for i in self.seq}
        self.sites = [i for i in self.seq if indirect(i)]
        self.tables, self.preds, self.written = {}, defaultdict(set), {}
        landing = img.elf.frame(a)["sites"] or []
        for j, i in enumerate(self.seq):
            p = i.address
            exit_call = False
            if i.mnemonic == "call" and noreturn:
                if i.operands[0].type == X86_OP_IMM:
                    exit_call = i.operands[0].imm in noreturn
                elif "rip" in i.op_str:
                    exit_call = img.reloc.get(rip(i), (None, None, None))[2] in noreturn
            if not exit_call and i.mnemonic not in ("ret", "ud2", "int3", "jmp") and p+i.size in self.ins:
                self.preds[p+i.size].add(p)
            if i.group(CS_GRP_JUMP):
                op = i.operands[0]
                if op.type == X86_OP_IMM:
                    if op.imm in self.ins:
                        self.preds[op.imm].add(p)
                elif (t := table(img, self.seq, j, self.ins)):
                    self.tables[p] = t
                    for arm in t["arms"]:
                        self.preds[int(arm, 16)].add(p)
            if i.mnemonic == "call":
                for lo, n, dest, action in landing:
                    if dest and a+lo <= p < a+lo+n:
                        require(a+dest in self.ins, "invalid LSDA landing pad")
                        self.preds[a+dest].add(p)
            self.written[p] = {register(i, r) for r in i.regs_access()[1]}
            if i.mnemonic == "call":
                self.written[p].update(VOLATILE)
            for op in i.operands:
                if (op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and
                        op.access & CS_AC_WRITE and not op.mem.index):
                    self.written[p].update(range(op.mem.disp, op.mem.disp + op.size))

        # Ignore unreachable padding after unconditional jumps.
        edges = defaultdict(set)
        for ip, preds in self.preds.items():
            for p in preds:
                edges[p].add(ip)
        reachable, work = set(), [a]
        while work:
            p = work.pop()
            if p not in reachable:
                reachable.add(p)
                work.extend(edges[p])
        for ip in self.preds:
            self.preds[ip].intersection_update(reachable)
        require(all(i.address in reachable for i in self.sites), f"{a:#x} unreachable site")

    def defs(self, pc, name):
        """All possible nearest writers on paths to pc. None denotes entry or an unproved origin."""
        found, pending, seen = set(), [pc], set()
        while pending:
            ip = pending.pop()
            if ip in seen:
                continue
            seen.add(ip)
            if ip == self.a or not self.preds[ip]:
                found.add(None)
            for p in self.preds[ip]:
                if name in self.written[p]:
                    found.add(p)
                else:
                    pending.append(p)
        return found

    def operand(self, site):
        op = site.operands[0]
        return reg(site, op) if op.type == X86_OP_REG else register(site, op.mem.base)


    def dominates(self, source, pc):
        """Does every CFG path from the sole FDE entry to pc visit source?"""
        pending, seen = [pc], set()
        while pending:
            p = pending.pop()
            if p == source or p in seen:
                continue
            seen.add(p)
            if p == self.a or not self.preds[p]:
                return False
            pending.extend(self.preds[p])
        return True

    def definition(self, pc, name):
        addr = unique(self.defs(pc, name), f"{pc:#x} {name} definitions")
        require(addr is not None, f"{pc:#x} {name} missing definition")
        return self.ins[addr]

    def stack_writer(self, pc, offset):
        return self.ins[unique((self.definition(pc, offset+k).address for k in range(8)),
                               f"{pc:#x} overlapping stack stores")]

    def check(self, pc, mnemonic, operands=None):
        i = self.ins[pc]
        require(i.mnemonic == mnemonic and (operands is None or i.op_str == operands),
                f"unexpected instruction at {pc:#x}")
        return i

    def after(self, pc, n):
        j = list(self.ins).index(pc)
        return self.seq[j:j+n]


def line(i):
    return f"{i.address:#x} {i.mnemonic} {i.op_str}"


def mem(i, index=1):
    op = i.operands[index]
    require(op.type == X86_OP_MEM and not op.mem.index and op.size == 8, line(i))
    return register(i, op.mem.base), op.mem.disp


def relative_code(img, slot):
    target = img.relative(slot)
    require(target in img.elf.fdes and img.contains(".text", target), "not a text FDE start")
    return target


def entry_xrefs(img, targets):
    # Candidate E8/E9 displacements in .text must occupy complete decoded instructions.
    s = img.elf.secs[".text"]
    start = s["address"]
    raw = img.read(".text", start, s["size"])
    fdes = sorted(img.elf.fdes)
    byroot = defaultdict(dict)
    for m in re.finditer(rb"[\xe8\xe9]", raw):
        n = m.start()
        if n+5 > len(raw):
            continue
        dest = start+n+5+struct.unpack_from("<i", raw, n+1)[0]
        if dest in targets:
            root = fdes[bisect_right(fdes, start+n)-1]
            byroot[root][start+n] = dest
    result = defaultdict(list)
    for root, cs in sorted(byroot.items()):
        for i in img.decode(root):
            if i.address in cs and i.mnemonic in ("call", "jmp") and i.operands[0].imm == cs[i.address]:
                result[cs[i.address]].append((root, i.address))
    return result


def registry():
    rows = byte_progress.load_registry(Path.cwd())["windows"]
    roots = {r["start"]: r for r in rows if r.get("target") == "node115" and
             r["component"] == "storage" and r.get("dependency")}
    # Validate only the pinned cohort on replay. Additions require a new analysis.
    data = byte_progress.load_registry(Path.cwd(), "research/data-windows.json")["data_windows"]
    return (roots, {r["address"]: r for r in data if r["target"] == "node115"},
            {r["start"]: r for r in rows if r.get("target") == "node115"})


def cohort(img, roots):
    result = []
    for a, w in sorted(roots.items()):
        body = img.body(a)
        require(w["end"] == a+len(body) and w["target_body_sha256"] == sha(body), f"FDE {a:#x}")
        result.append([hex(a), hex(w["end"]), w["dependency"], w["id"], sha(body)])
    require(len(result) == 456 and 0x23702c0 in roots, "Storage dependency scope")
    return result


def partitions(img, flows, windows):
    tables = {int(t["base"], 16): t for f in flows for t in f.tables.values()}
    used = set()
    out = []
    for a, w in sorted(windows.items()):
        bases = sorted(t for t in tables if a <= t < a+w["size"])
        if not bases:
            continue
        cursor = a
        for b in bases:
            require(b == cursor and b not in used, "gap or overlap between jump tables")
            cursor += tables[b]["count"] * 4
            used.add(b)
        require(cursor == a+w["size"] and w["section"] == ".rodata", "table extent")
        digest = sha(img.read(".rodata", a, w["size"]))
        require(digest == w["target_body_sha256"], "wrong registered table digest")
        out.append([hex(a), w["size"], w["id"], digest])
    require(used == set(tables) and len(used) == 29 and len(out) == 19, "missing table segment")
    return out


def code_table(img, addr, n):
    require(img.contains(".data.rel.ro", addr, 8*n), "vtable section")
    return [relative_code(img, addr + 8*i) for i in range(n)]


def snapshot(img, callers):
    """Follow the actual closure captures all the way to both indirect calls."""
    fold, convert = 0x2702d20, 0x22b6070
    pair = [0x22b6490, 0x22b7d50]
    require(callers[fold] == [(convert, 0x22b6189)], "snapshot fold direct caller")
    closure = Flow(img, convert)
    pc = 0x22b6189
    arg = closure.definition(pc, "rsi")
    require(arg.op_str == "rsi, [rsp + 0x58]" and arg.mnemonic == "lea", "fold closure pointer")
    pointer = closure.stack_writer(pc, 0x58+0x20)
    off = closure.definition(pointer.address, "r15")
    value = closure.stack_writer(pc, 0x20)
    require(pointer.op_str == "qword ptr [rsp + 0x78], r15" and
            off.mnemonic == "lea" and off.op_str == "r15, [rsp + 0x20]" and
            value.op_str == "qword ptr [rsp + 0x20], rcx" and
            closure.defs(value.address, "rcx") == {None}, "snapshot entry RCX")
    require(Counter(a for a, _ in callers[convert]) == Counter({a: 3 for a in pair}),
            "snapshot conversion direct callers")
    paths, targets = [], []
    for a in pair:
        frame = Flow(img, a)
        pro = frame.seq[:7]
        require([i.mnemonic for i in pro] == ["push"]*6 + ["sub"] and
                pro[-1].op_str == "rsp, 0x2a8", "snapshot saved arguments")
        delta = 6*8 + 0x2a8
        incoming = []
        for parent, cp in callers[convert]:
            if a != parent:
                continue
            frame.check(cp, "call", hex(convert))
            use = frame.definition(cp, "rcx")
            load = frame.definition(use.address, "rbx") if use.op_str == "rcx, rbx" else use
            require(load.mnemonic == "mov" and mem(load) == ("rsp", delta+24)
                    and frame.defs(load.address, delta+24) == {None}, "incoming stack argument")
            incoming.append(HEX((load.address, use.address, cp)))
        [(driver, call)] = callers[a]
        upstream = Flow(img, driver)
        upstream.check(call, "call", hex(a))
        end = list(upstream.ins).index(call)
        push = upstream.seq[end-3:end]
        require([(i.mnemonic, i.op_str) for i in push] == [("push", "r10"), ("push", "r14"), ("push", "rbx")],
                "entry +24 via three pushes and return address")
        source = upstream.definition(push[0].address, "r10")
        target = rip(source)
        require(source.mnemonic == "lea" and target in img.elf.fdes, "function pointer source")
        targets.append(target)
        paths.append(dict(driver=hex(driver), source=line(source), pushes=HEX(i.address for i in push),
                          call=hex(call), callee=hex(a), frame_delta=hex(delta), convert_paths=incoming))
    require(not any(kind == 8 and addend in (fold, convert, *pair)
                    for kind, _, addend in img.reloc.values()), "unexpected relative entry reference")
    return dict(target=hex(unique(targets, "snapshot callback")), paths=paths,
                closure=list(map(line, (value, off, pointer, arg, closure.ins[pc]))))


def panic_exits(img):
    # Never-returning async-state diagnostics avoid spurious fallthrough between
    # adjacent case blocks when proving the base of nested JoinHandle drops.
    for addr, suffix in ((0x1681e60, b"completion"), (0x1681e80, b"panicking")):
        seq = img.decode(addr)
        msg = b"`async fn` resumed after " + suffix
        require(img.read(".rodata", rip(seq[-3]), len(msg)) == msg and
                seq[-1].mnemonic == "call" and not any(i.mnemonic == "ret" for i in seq),
                "async state panic")
    resume = next(CS.disasm(img.read(".plt", 0x63f0a50, 16), 0x63f0a50))
    require(resume.mnemonic == "jmp" and img.reloc[rip(resume)] == (7, "_Unwind_Resume", 0), "resume PLT")
    return {0x1681e60, 0x1681e80, 0x63f0a50}


def task(img, point):
    """Recover task header initialization, return, outer and nested future slots."""
    if point:
        factory, copy, size, parent, start, off = 0x2b3ddb0, 0x2b3df4b, 0x480, 0x2a191e0, 0x2a1934e, 0x98
        nested, step, inner, outer, join = 0x2a19572, 0x48, 0x29ec2f0, 0x29e6c90, 0x2a1936f
    else:
        factory, copy, size, parent, start, off = 0x2b3daa0, 0x2b3dc53, 0x100, 0x2a0acc0, 0x2a0afd5, 0xa8
        nested, step, inner, outer, join = 0x2a0b29d, 0x50, 0x29ec150, 0x29e7380, 0x2a0affa
    f = Flow(img, factory)
    require(img.reloc[rip(f.check(copy, "call"))] == (6, "memcpy", 0), "task header copy")
    base = f.definition(copy, "rsi")
    require(base.mnemonic == "lea" and base.op_str == "rsi, [rsp + 0x80]" and
            f.definition(copy, "rdi").op_str == "rdi, r15" and
            f.definition(copy, "rdx").op_str == f"edx, {size:#x}", "copy parameters")
    store = f.stack_writer(copy, 0x80+0x10)
    require(store.op_str == "qword ptr [rsp + 0x90], rsi", "header metadata")
    source = f.definition(store.address, "rsi")
    require(source.mnemonic == "lea", "metadata address")
    address = rip(source)
    callbacks = code_table(img, address, 7)
    ptr = f.definition(copy, "r15")
    alloc = f.definition(ptr.address, "rax")
    require(ptr.op_str == "r15, rax" and alloc.mnemonic == "call" and
            relative_code(img, rip(alloc)) == 0x63577f0 and
            f.definition(alloc.address, "rdi").op_str == f"edi, {size:#x}", "allocation")
    ret = unique((i.address for i in f.seq if i.mnemonic == "ret"), "normal return")
    result = f.definition(ret, "rax")
    require(all(f.dominates(copy, p) for p in [ret, *(i.address for i in f.sites)]), "task not copied")
    require(result.op_str == "rax, r15" and f.definition(result.address, "r15").address == ptr.address, "task return")
    g = Flow(img, parent, panic_exits(img))
    g.check(parent+0x11, "mov", "rbx, rsi")
    spawn = g.check(start, "call", hex(factory))
    saved = g.check(start+spawn.size, "mov", f"qword ptr [rbx + {off:#x}], rax")
    join_arg = g.definition(join, "rsi")
    handle = g.definition(join_arg.address, "r13")
    require(join_arg.op_str == "rsi, r13" and handle.op_str == f"r13, [rbx + {off:#x}]" and
            handle.mnemonic == "lea", "join receiver")
    poll = g.check(join, "call")
    tag, state = (0x2a19382, "rbp") if point else (0x2a0b00a, "r14")
    tag_set = g.check(tag, "mov", f"byte ptr [{state}], 3")
    tag_bases = sorted(g.defs(tag, state))
    for src in tag_bases:
        g.check(src, "lea", f"{state}, [rbx + {off+8:#x}]")
    require(g.dominates(join, tag), "pending handle state")
    # Verify one point wrapper using the same address for poll and outer cleanup.
    # The range reader itself dispatches its embedded cleanup with the saved base.
    if point:
        wrapper = Flow(img, 0x2a0bf50, panic_exits(img))
        wrapper.check(0x2a0c07f, "lea", "r15, [rbx + 0x20]")
        shared = []
        for p in (0x2a0c08e, 0x2a0c151, 0x2a0c2b4):
            first = p == 0x2a0c08e
            wrapper.check(p, "call", hex(parent if first else outer))
            arg = wrapper.definition(p, "rsi" if first else "rdi")
            require(arg.op_str.endswith(", r15") and wrapper.defs(p, "r15") == {0x2a0c07f},
                    "point receiver shared by poll and cleanup")
            shared.extend(map(line, (arg, wrapper.ins[p])))
    else:
        shared = []
        for p in (0x2a0b0df, 0x2a0b2c2):
            g.check(p, "call", hex(outer))
            arg = g.definition(p, "rdi")
            require(arg.op_str == "rdi, rbx" and g.defs(p, "rbx") == {parent+0x11},
                    "range reader cleanup")
            shared.extend(map(line, (arg, g.ins[p])))
    g.check(nested, "call", hex(inner))
    require(g.definition(nested, "rdi").op_str == "rdi, r15", "nested cleanup")
    bases = sorted(g.defs(nested, "r15"))
    for pc in bases:
        g.check(pc, "lea", f"r15, [rbx + {step:#x}]")
    drop = Flow(img, outer)
    drop.check(outer+4, "mov", "rbx, rdi")
    drop.check(outer+0x1b, "movzx", f"eax, byte ptr [rbx + {off+8:#x}]")
    drop.check(outer+0x22, "cmp", "eax, 3")
    drop.check(outer+0x25, "je", hex(outer+0x88))
    drop.check(outer+0x88, "mov", f"rdi, qword ptr [rbx + {off:#x}]")
    sub = Flow(img, inner)
    sub.check(inner+1, "movzx", f"eax, byte ptr [rdi + {off-step+8:#x}]")
    sub.check(inner+9, "cmp", "eax, 3")
    sub.check(inner+0xe, "mov", f"rdi, qword ptr [rdi + {off-step:#x}]")
    return dict(factory=hex(factory), table=hex(address), callbacks=HEX(callbacks),
                header=list(map(line, (source, store, alloc, ptr, base, f.ins[copy], result))),
                size=size, parent=hex(parent), handle=list(map(line, (spawn, saved, handle, join_arg, poll))),
                outer=hex(outer), inner=hex(inner), handle_offset=hex(off), nested_offset=hex(step),
                nested_bases=HEX(bases), nested_drop=hex(nested), shared_receiver=shared,
                pending_state=line(tag_set), pending_bases=HEX(tag_bases))


def counters(img):
    require(img.elf.secs[".bss"]["type"] == 8 and img.contains(".bss", 0x6500090, 8) and
            0x6500090 not in img.reloc, "counter must be in SHT_NOBITS")
    out = []
    for a, load in ((0x2b2be60, 0x2b2c3c3), (0x2b2be60, 0x2b2c49f),
                    (0x2b230d0, 0x2b235ed), (0x2b31de0, 0x2b31fd5)):
        seq = img.decode(a)
        k = next(j for j, i in enumerate(seq) if i.address == load)
        call = next(i for i in reversed(seq[:k]) if i.mnemonic == "call")
        slot, dec = seq[k:k+2]
        require(relative_code(img, rip(call)) == 0x5bb19f0 and rip(slot) == 0x64dfe90 and
                img.contains(".got", rip(slot), 8) and img.relative(rip(slot)) == 0x6500090,
                "panic counter GOT")
        require(slot.mnemonic == "mov" and dec.mnemonic == "lock dec" and
                mem(dec, 0) == (reg(slot, slot.operands[0]), 0), "atomic decrement")
        tls = [i for i in seq[k+2:k+6] if "fs:" in i.op_str][:2]
        require(len(tls) == 2 and tls[0].mnemonic == "dec" and tls[0].disp == -0x460 and
                tls[1].mnemonic == "mov" and tls[1].disp == -0x458 and tls[1].operands[1].imm == 0,
                "TLS pair")
        out.append(dict(start=hex(a), sequence=list(map(line, (call, slot, dec, *tls)))))
    return dict(got="0x64dfe90", pointee="0x6500090", section=".bss", sequences=out)


def bytes_tables(img):
    """Concrete alternatives. These are witnesses, never an exhaustive per-receiver target list."""
    outputs = []
    tables = set()
    for a, pc in ((0x3efa580, 0x3efa735), (0x3efaab0, 0x3eface7), (0x3efaeb0, 0x3efaf79)):
        f = Flow(img, a)
        require(f.ins[pc].mnemonic == "mov" and f.ins[pc].op_str.endswith(" + 8], rax"),
                "Bytes descriptor output")
        alternatives = []
        for d in sorted(f.defs(pc, "rax")):
            src = f.ins[d]
            require(src.mnemonic in ("mov", "lea"), "Bytes address")
            addr = rip(src) if src.mnemonic == "lea" else img.relative(rip(src))
            alternatives.append([line(src), hex(addr)])
            tables.add(addr)
        outputs.append(dict(start=hex(a), store=line(f.ins[pc]), alternatives=alternatives))
    require(tables == {0x6403fc0, 0x6404008, 0x64040e8, 0x64040c0}, "Bytes contrasting vtables")
    return dict(materializations=outputs, callbacks={hex(a): HEX(code_table(img, a, 5)) for a in sorted(tables)})


def bytes_receiver(f, pc, load):
    # In the 32-byte Bytes layout the vtable, buf, len and data occupy +0,+8,+16,+24.
    base, off = mem(load)
    buf, length = [f.definition(pc, arg) for arg in ("rsi", "rdx")]
    require(buf.mnemonic == length.mnemonic == "mov" and mem(buf) == (base, off+8), "Bytes buffer")
    args = [buf, length]
    if base == "rdi" and off > 0:
        receiver = f.definition(pc, "rdi")
        require(receiver.op_str == f"rdi, {off+24:#x}" and receiver.mnemonic == "add" and
                mem(length) == ("rbx", off+16), "row header")
        saved = f.definition(length.address, "rbx")
        require(saved.op_str == "rbx, rdi" and f.defs(saved.address, "rdi") == {None}, "row base")
        args.extend((saved, receiver))
    else:
        require(mem(length) == (base, off+16), "Bytes length")
        if base == "rdi":
            require(off == -24 and f.defs(load.address, base) == f.defs(pc, base), "data field cursor")
        else:
            receiver = f.definition(pc, "rdi")
            if off == -24:
                require(receiver.op_str == f"rdi, {base}" and receiver.mnemonic == "mov", "data cursor")
            else:
                require(receiver.mnemonic == "lea" and mem(receiver) == (base, off+24), "Bytes data field")
            args.append(receiver)
    return [line(i) for i in sorted(args, key=lambda x: x.address)]


def got(img, defs):
    slot = unique((rip(d) for d in defs), "inconsistent GOT sources")
    require(img.contains(".got", slot, 8) and all(d.mnemonic == "mov" and mem(d)[0] == "rip"
                                                 for d in defs), "GOT value")
    kind, name, addend = img.reloc[slot]
    if kind == 8:
        return "fixed", [hex(relative_code(img, slot))], [], dict(got=hex(slot), relocation="R_X86_64_RELATIVE")
    require(kind == 6 and name and addend == 0, "named import")
    return "symbol", [], [name], dict(got=hex(slot), relocation="R_X86_64_GLOB_DAT")


def formatter(f, pc, load):
    base, off = mem(load)
    require(off == 8, "fmt metadata")
    if base == "r14":
        owner = f.definition(load.address, base)
        saved = f.definition(owner.address, "rbx")
        require(mem(owner) == ("rbx", 0) and saved.op_str == "rbx, rdi" and
                f.defs(saved.address, "rdi") == {None}, "fmt nested receiver")
        return [line(saved), line(owner)]
    if base == "rax":
        restore = f.definition(load.address, base)
        keep = f.stack_writer(restore.address, 0)
        saved = f.definition(keep.address, reg(keep, keep.operands[1]))
        require(mem(restore) == ("rsp", 0) and keep.mnemonic == "mov" and
                saved.mnemonic == "mov" and reg(saved, saved.operands[1]) == "rsi" and f.defs(saved.address, "rsi") == {None}, "fmt spill")
        return list(map(line, (saved, keep, restore)))
    require(base == "rsi" and f.defs(load.address, base) == {None}, f"{pc:#x} formatter argument")
    return ["entry rsi"]


def adapter(f, pc, load):
    save = f.stack_writer(load.address, 0x20)
    source = f.definition(save.address, "rax")
    require(save.op_str == "qword ptr [rsp + 0x20], rax" and source.mnemonic == "lea", "adapter store")
    table = rip(source)
    require(table == 0x64078f8 and f.img.contains(".data.rel.ro", table, 48), "adapter vtable")
    call = f.after(save.address, 4)[-1]
    require(call.mnemonic == "call" and call.operands[0].type == X86_OP_IMM and
            call.operands[0].imm in f.img.elf.fdes and
            f.definition(call.address, "rsi").op_str == "rsi, [rsp + 0x18]" and
            f.definition(pc, "rdi").op_str == "rdi, qword ptr [rsp + 0x18]", "adapter path")
    return hex(relative_code(f.img, table+24)), dict(table=hex(table), prepare=list(map(line, (source, save, call))))


def task_use(f, pc, load, slot, binding):
    base, off = mem(load)
    require(off == 16, "task header vtable")
    source = f.definition(load.address, base)
    evidence = [line(source)]
    if f.a == 0x2b3ddb0:
        kind, scope = "point", "fixed"
        require(source.op_str == "r15, rax" and f.definition(pc, "rdi").op_str == "rdi, r15" and
                source.address == 0x2b3df21 and slot == 32, "factory slow drop")
    elif f.a == 0x2e4b3d0:
        kind, scope = "point", "producer"
        saved = f.definition(source.address, "r12")
        require(source.op_str == "rdi, qword ptr [r12]" and saved.op_str == "r12, rsi" and
                f.defs(saved.address, "rsi") == {None} and slot == 24, "JoinHandle poll")
        evidence.insert(0, line(saved))
    else:
        kind = "point" if f.a in (0x29e6c90, 0x29ec2f0) else "range"
        scope = "producer"
        task_info = binding[kind]
        require(slot == 32 and (hex(f.a) == task_info["inner"] and source.address == f.a + 14 or
                                hex(f.a) == task_info["outer"] and source.address == f.a + 0x88),
                "task handle field")
    info = binding[kind]
    return scope, info["callbacks"][slot//8], dict(task=kind, table=info["table"], receiver=evidence)


def tag_evidence(f, t):
    p = int(t["instructions"][1], 16)
    src = f.definition(p, t["index"])
    addr = int(t["base"], 16)
    if addr == 0x604944:
        require(src.op_str == "eax, dl" and f.defs(src.address, "rdx") == {0x2b2be8f, 0x2b2beba},
                "task selector")
        low = f.check(0x2b2be8f, "and", "dl, 1")
        high = f.check(0x2b2beba, "or", "dl, 2")
        bit = f.definition(high.address, "rdx")
        require(bit.mnemonic == "setb" and bit.op_str == "dl", "task transition bit")
        return list(map(line, (low, bit, high, src)))
    if addr == 0x944284:
        require(src.mnemonic == "cmovs" and src.op_str == "rax, rcx" and
                f.definition(src.address, "rax").op_str == "eax, 4", "encoder tag")
        return [line(i) for i in f.seq if f.a < i.address <= src.address]
    operand = {0x6ffd00: "r8d, al", 0x7000cc: "edx, cl", 0x700474: "eax, byte ptr [rsp + 1]",
               0x944260: "eax, byte ptr [rdi]"}[addr]
    require(src.mnemonic == "movzx" and src.op_str == operand, "valid enum selector")
    return [line(src)]


def classify(f, i, binding):
    pc = i.address
    result = dict(start=hex(f.a), pc=hex(pc), op=i.mnemonic, operands=i.op_str,
                  targets=[], target_symbols=[], evidence={})
    e = result["evidence"]

    def done(kind, how, scope="receiver", targets=(), symbols=()):
        result.update(classification=kind, mechanism=how, scope=scope,
                      targets=list(targets), target_symbols=list(symbols))
        return result

    if pc in f.tables:
        t = f.tables[pc]
        e.update(t)
        if t["guard"] is None:
            e["tag_source"] = tag_evidence(f, t)
        return done("table", "jump_table", "local", HEX(sorted(set(int(a, 16) for a in t["arms"]))))
    name = f.operand(i)
    pcs = f.defs(pc, name)
    require(pcs and None not in pcs, f"{pc:#x} incomplete base definitions")
    defs = [f.ins[p] for p in sorted(pcs)]
    e["definitions"] = list(map(line, defs))
    if all("rip" in d.op_str for d in defs):
        require(i.operands[0].type == X86_OP_REG, "register transfer")
        scope, targets, symbols, proof = got(f.img, defs)
        e.update(proof)
        return done("static", "got_register", scope, targets, symbols)
    [d] = defs
    require(d.mnemonic == "mov", "unhandled definition")
    base, off = mem(d)
    if i.operands[0].type == X86_OP_REG:
        e["slot"] = hex(off)
        if i.mnemonic == "jmp":
            require(off == 24, "tail slot")
            receiver = f.definition(d.address, base)
            e["source"] = formatter(f, pc, receiver) + [line(receiver)]
            return done("dynamic", "fmt_write")
        _, test, branch, receiver, call = f.after(d.address, 5)
        require(off == 0 and test.op_str == "rax, rax" and test.mnemonic == "test" and
                branch.mnemonic == "je" and branch.operands[0].imm == pc+i.size and call.address == pc,
                "nullable payload destructor")
        metadata = f.definition(d.address, base)
        if base == "rdx":
            require(metadata.mnemonic == "call" and relative_code(f.img, rip(metadata)) == 0x5bb19f0,
                    "panic metadata source")
        else:
            require(mem(metadata)[1] == (0x20 if f.a == 0x2ab3c40 else 0x18), "panic metadata field")
        e["source"] = list(map(line, (metadata, test, branch, receiver)))
        return done("dynamic", "payload_drop")
    _, slot = mem(i, 0)
    e["slot"] = hex(slot)
    if name == "r14":
        require(f.a == 0x26e1660 and (base, off) == ("rbx", 8) and slot in (24, 32),
                "Rayon item dispatch")
        f.check(0x26e170b, "mov", "r13, qword ptr [rbx]")
        e["source"] = [line(f.ins[0x26e170b]), line(f.definition(pc, "rdi")), line(f.definition(pc, "rsi"))]
        return done("dynamic", "trait_method")
    if off == 16 and slot in (24, 32):
        scope, target, proof = task_use(f, pc, d, slot, binding)
        e.update(proof)
        return done("static", "task_method", scope, [target])
    if slot == 32:
        e["args"] = bytes_receiver(f, pc, d)
        return done("dynamic", "bytes_drop")
    if slot == 24 and (base, off) == ("rsp", 32):
        target, proof = adapter(f, pc, d)
        e.update(proof)
        return done("static", "pad_adapter", "formatter", [target])
    if slot == 24 and off == 8:
        e["source"] = formatter(f, pc, d)
        return done("dynamic", "fmt_write")
    if slot == 24 and off in (0x88, 0x430):
        _, test, branch, receiver, call = f.after(d.address, 5)
        saved = f.definition(d.address, base)
        require(base == "rbx" and saved.op_str == "rbx, rdi" and test.op_str == "rax, rax" and
                branch.mnemonic == "je" and branch.operands[0].imm == pc+i.size and
                mem(receiver) == ("rbx", off+8) and call.address == pc, "optional Waker")
        e["source"] = list(map(line, (saved, test, branch, receiver)))
        return done("dynamic", "waker_drop")
    if slot == 0 and (base, off) == ("rsp", 24):
        store = f.stack_writer(d.address, off)
        source = f.definition(store.address, "rax")
        require(store.op_str == "qword ptr [rsp + 0x18], rax" and mem(source) == ("rsi", 32) and
                f.defs(source.address, "rsi") == {None} and f.a == 0x2702d20, "snapshot closure")
        e["source"] = list(map(line, (source, store)))
        return done("static", "snapshot_callback", "producer", [binding["snapshot"]["target"]])
    if slot == 0 and (base, off) == ("rdi", 0):
        source = f.definition(d.address, "rdi")
        require(source.mnemonic == "mov" and source.operands[1].type == X86_OP_MEM, "error receiver")
        e["source"] = [line(source)]
        return done("dynamic", "error_drop")
    raise ValueError(f"unclassified site {pc:#x}")


def bindings(img):
    callers = entry_xrefs(img, {0x22b6070, 0x2702d20, 0x22b6490, 0x22b7d50, 0x2e4b3d0, 0x29ec150, 0x29ec2f0})
    for fn, edge in ((0x2e4b3d0, (0x2a191e0, 0x2a1936f)), (0x29ec2f0, (0x2a191e0, 0x2a19572)),
                     (0x29ec150, (0x2a0acc0, 0x2a0b29d))):
        require(callers[fn] == [edge], "task direct callers")
    return dict(snapshot=snapshot(img, callers), point=task(img, True), range=task(img, False),
                panic_counter=counters(img), bytes_examples=bytes_tables(img))


# Hash of the materialized [function rows, table rows] in records.json, compact JSON.
COHORT = "73ff296665331eca29c4bdff817af9ccd0497d11981776fbb2ec100078aa1c62"


def compact(obj):
    return json.dumps(obj, separators=(",", ":"))


def render(packet):
    lines = ["{"]
    for key, value in packet.items():
        if key in ("functions", "table_windows", "target_windows", "sites"):
            body = "[\n" + ",\n".join("    " + compact(row) for row in value) + "\n  ]"
        else:
            body = json.dumps(value, indent=2).replace("\n", "\n  ")
        lines.append(f'  "{key}": {body},')
    lines[-1] = lines[-1][:-1]
    return "\n".join(lines) + "\n}\n"


def inputs(saved, offline):
    if offline:
        functions = {int(a, 16): dict(end=int(end, 16), dependency=dep, id=name, target_body_sha256=h)
                     for a, end, dep, name, h in saved["functions"]}
        windows = {int(a, 16): dict(section=".rodata", size=n, id=name, target_body_sha256=h)
                   for a, n, name, h in saved["table_windows"]}
        callees = {int(a, 16): dict(end=int(end, 16), id=name, target_body_sha256=h)
                   for a, end, name, h in saved["target_windows"]}
        return functions, windows, callees
    functions, windows, callees = registry()
    if saved is not None:
        pinned = {int(row[0], 16) for row in saved["functions"]}
        require(pinned <= functions.keys(), "missing Storage dependencies")
        print(f"Registry contains {len(functions)} Storage dependencies. Checking {len(pinned)} pinned rows.")
        functions = {a: functions[a] for a in pinned}
    return functions, windows, callees


def target_windows(img, sites, callees):
    addresses = sorted({int(x, 16) for s in sites if s["classification"] == "static" for x in s["targets"]})
    rows = []
    for a in addresses:
        w = callees[a]
        h = sha(img.body(a))
        require(w["end"] == img.elf.fdes[a]["end"] and w["target_body_sha256"] == h, "callee window")
        rows.append([hex(a), hex(w["end"]), w["id"], h])
    return rows


def validate(expected, actual):
    for key in expected:
        require(actual.get(key) == expected[key], f"{key} mismatch")
    require(set(actual) == set(expected), "unexpected keys")


def controls(img, flows, expected):
    import copy

    def reject(label, fn):
        try:
            fn()
        except ValueError as exc:
            print(f"Rejected {label} ({exc})")
            return
        raise ValueError(f"accepted {label}")

    def altered(label, change):
        candidate = copy.deepcopy(expected)
        change(candidate)
        reject(label, lambda: validate(expected, candidate))

    def site(result, mech):
        return next(s for s in result["sites"] if s["mechanism"] == mech)

    altered("missing transfer", lambda c: c["sites"].pop())
    altered("wrong node", lambda c: c.update(target_sha256="0"*64))
    altered("invented Bytes drop callee", lambda c: site(c, "bytes_drop").update(targets=["0x161bc50"]))
    altered("other snapshot delegate", lambda c: site(c, "snapshot_callback").update(targets=["0x2774990"]))
    altered("swapped task table", lambda c: site(c, "task_method")["evidence"].update(table="0x64494c0"))
    altered("short table", lambda c: site(c, "jump_table")["evidence"]["arms"].pop())
    altered("counter as callback", lambda c: next(s for s in c["sites"] if s["pc"] == "0x2b2c3f1").update(
        targets=["0x6500090"]))
    # Also mutate copies of analysis inputs and run their specific proof conditions.
    f = next(f for f in flows if f.a == 0x16912f0)
    d = f.definition(0x169135e, "r13")
    f2 = next(f for f in flows if f.a == 0x2702d20)
    memcpy = f2.definition(0x2702dc0, "r12")
    reject("conflicting register sources", lambda: got(img, [d, memcpy]))
    reject("data address as code", lambda: relative_code(img, 0x64dfe90))
    reject("read .bss as initialized bytes", lambda: img.read(".bss", 0x6500090, 8))
    bad = copy.copy(img)
    bad.reloc = img.reloc.copy()
    bad.reloc[0x64dfe90] = (8, "", 0x6500098)
    reject("shifted GOT counter", lambda: counters(bad))
    bad.reloc[rip(d)] = (6, "", 0)
    reject("nameless dynamic import", lambda: got(bad, [d]))
    _, data, _ = inputs(expected, True)
    data[0x6ffd00]["size"] -= 4
    reject("truncated data window", lambda: partitions(img, flows, data))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="regenerate the pinned records from the registry")
    mode.add_argument("--snapshot", action="store_true", help="use pinned cohort rows instead of loading registries")
    options = parser.parse_args()
    saved = None if options.write else json.loads(RECORDS.read_bytes())
    img = Image()
    print(f"Linux x86-64 node #115 {SHA}")
    functions, data, callees = inputs(saved, options.snapshot)
    rows = cohort(img, functions)
    flows = [Flow(img, a) for a in sorted(functions)]
    windows = partitions(img, flows, data)
    require(sha(compact([rows, windows]).encode()) == COHORT, "wrong cohort digest")
    binding = bindings(img)
    sites = [classify(f, i, binding) for f in flows for i in f.sites]
    require(len(set(s["pc"] for s in sites)) == len(sites) == 360, "transfer census")
    counts = Counter(s["classification"] for s in sites)
    summary = dict(functions=len(flows), body_bytes=sum(len(img.body(f.a)) for f in flows),
                   with_sites=sum(bool(f.sites) for f in flows), sites=len(sites),
                   **{k: counts[k] for k in ("static", "table", "dynamic", "unresolved")},
                   mechanisms=dict(sorted(Counter(s["mechanism"] for s in sites).items())),
                   scopes=dict(sorted(Counter(s["scope"] for s in sites).items())),
                   table_entries=sum(s["evidence"]["count"] for s in sites if s["classification"] == "table"),
                   distinct_table_destinations=len({x for s in sites if s["classification"] == "table"
                                                    for x in s["targets"]}))
    targets = target_windows(img, sites, callees)
    summary["distinct_static_fdes"] = len(targets)
    result = dict(target_sha256=SHA, summary=summary, functions=rows, table_windows=windows,
                  target_windows=targets, bindings=binding, sites=sites)
    print(compact(summary))
    controls(img, flows, result)
    if options.write:
        RECORDS.write_text(render(result))
        saved = json.loads(RECORDS.read_bytes())
    validate(result, saved)
    print(f"PASS {sha(RECORDS.read_bytes())} records.json")


if __name__ == "__main__":
    main()
