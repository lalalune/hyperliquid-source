"""Compare pollers directly, without constructing or placing a synthetic poller."""
from collections import Counter
from difflib import SequenceMatcher
import re

from gate_capture import (A, B, DRIVERS, EXECS, LAUNCH, POLLS, STATIC, VAULTS,
                     direct, expect, fmt, need, rip, sha)


def xrefs(c):
    import numpy as np
    text = c.image.named[".text"]
    # Every possible rel32 field in .text, allowing 0..8 trailing immediate bytes.
    # This is only a candidate pass. Validate the decoded operand at an instruction
    # boundary reached by disassembling the containing FDE from its start.
    candidates = []
    for p in range(0, text["size"]-3, 1 << 20):
        n = min((1 << 20), text["size"]-3-p)
        words = np.ndarray(n, dtype="<i4", buffer=c.image.blob, offset=text["offset"]+p, strides=(1,))
        pc = text["address"]+p
        near = words + np.arange(pc+4, pc+n+4, dtype=np.int64)
        hit = ((A-8 <= near) & (near <= A)) | ((B-8 <= near) & (near <= B))
        hit |= (STATIC-8 <= near) & (near < STATIC+32)
        for helper in VAULTS + DRIVERS:
            hit |= (helper-8 <= near) & (near <= helper)
        candidates.extend(pc+int(i) for i in np.flatnonzero(hit))
    hits, rejected = [], []
    def interesting(v):
        return v in POLLS+VAULTS+DRIVERS or (v is not None and STATIC <= v < STATIC+32)
    for p in candidates:
        start, _ = c.image.fde(p)
        i, = [i for i in c.ops(start).values() if i.address <= p < i.address+i.size]
        target = direct(i) or rip(i)
        if interesting(target) and p == i.address+(i.imm_offset if direct(i) else i.disp_offset):
            hits.append((start, i.address, i.mnemonic, target))
        else:
            rejected.append((p, start, i.address, target))
    expected = {(EXECS[0], 0x2AE4627, "call", A), (EXECS[0], 0x2AE548C, "call", A),
                (EXECS[1], 0x2CDE6F4, "call", B), (EXECS[1], 0x2CDF58B, "call", B)}
    need(set(h for h in hits if h[-1] in POLLS) == expected, "poller callers")
    uses = Counter((s, op, t-STATIC) for s, _, op, t in hits if STATIC <= t < STATIC+32)
    need(uses == Counter((s, op, n) for s in POLLS for op, offsets in
                         [("mov", [24, 0, 8, 16]), ("lea", [0, 24])] for n in offsets),
         "unexpected global access")
    taken = [slot for slot, value in c.rel.items() if interesting(value)]
    need(not taken, "address-taken RELATIVE")
    return dict(text_size=text["size"], total=len(candidates), references=hits,
                rejected=rejected, relative_pointers=taken)


def call(c, op):
    if direct(op):
        return "direct", "-", hex(direct(op))
    if rip(op) in c.rel:
        return "relative", hex(rip(op)), hex(c.rel[rip(op)])
    if rip(op) in c.symbols:
        return "dynamic", hex(rip(op)), c.symbols[rip(op)]
    need(rip(op) is None, "unclassified call slot")
    return "operand", "-", op.op_str


def whole(c):
    ca, cb = map(c.body, POLLS)
    calls = ["poller\tpc\tkind\tslot\ttarget_or_operand"]
    counts, summaries, ins = [], [], []
    for start, launch in zip(POLLS, LAUNCH):
        ops = list(c.ops(start).values())
        ins.append(ops)
        count = Counter()
        for op in ops:
            if op.mnemonic == "call":
                row = call(c, op)
                count[row] += 1
                calls.append("\t".join([hex(start), hex(op.address), *row]))
        counts.append(count)
        kinds = Counter()
        for (kind, _, _), number in count.items():
            kinds[kind] += number
        child, = [i.address for i in ops if i.mnemonic == "call" and direct(i) == launch]
        summaries.append(dict(start=start, calls=kinds, startup_call=child, startup_target=launch))
    # Alignment by mnemonic is descriptive only. Preserve both pc ranges for every edit.
    a, b = ins
    align = SequenceMatcher(None, [i.mnemonic for i in a], [i.mnemonic for i in b], autojunk=False)
    same_mnemonic = same_bytes = 0
    blocks = []
    for tag, i, j, k, l in align.get_opcodes():
        blocks.append((tag, a[i].address if i<len(a) else A+len(ca), j-i,
                       b[k].address if k<len(b) else B+len(cb), l-k))
        if tag == "equal":
            same_mnemonic += j-i
            same_bytes += sum(x.bytes == y.bytes for x, y in zip(a[i:j], b[k:l]))
    delta = []
    for left, right in (counts, counts[::-1]):
        delta.append([(*k, v) for k, v in sorted((left-right).items())])
    return dict(equal_at_same_offset=sum(x == y for x, y in zip(ca, cb)),
                equal_mnemonic=same_mnemonic, identical_aligned_instructions=same_bytes,
                alignment=blocks, call_summary=summaries, call_multiset_excess=delta), (
                    "\n".join(calls)+"\n").encode()


def reachable(ops, start):
    reached, todo = set(), [start]
    while todo:
        pc = todo.pop()
        if pc in reached or pc not in ops:
            continue
        reached.add(pc)
        i = ops[pc]
        if i.mnemonic.startswith("j") and direct(i):
            todo.append(direct(i))
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            todo.append(pc+i.size)
    return reached

def guard(ops, mode):
    fall = mode + 10
    join = direct(ops[mode+4])
    return sorted(reachable(ops, fall) - reachable(ops, join))


def vtable(c, at):
    return [c.rel.get(pc, int.from_bytes(c.data(pc, 8), "little")) for pc in range(at, at+32, 8)]


def guards(c):
    ops = [c.ops(start) for start in POLLS]
    modes = (0x2AEB5D8, 0x2CB6BF8)
    joins = (0x2AEBB0A, 0x2CB712A)
    exits = (0x2AEE954, 0x2CB9ED8)
    regions = []
    for block, mode, join in zip(ops, modes, joins):
        expect(block, mode-43, "lea r15, [rbx + 0x78]", "movdqu xmm0, xmmword ptr [rbx + 0x48]",
               "movdqu xmmword ptr [rbx + 0x78], xmm0", "mov rax, qword ptr [rbx + 0x58]",
               "mov qword ptr [rbx + 0x88], rax", "mov r13, qword ptr [rbx + 0x60]",
               "movq xmm1, r13", "movq xmm2, qword ptr [rbx + 0x68]", "movzx ebp, byte ptr [rbx + 0x6c]",
               "cmp byte ptr [rbx + 0x38], 2", f"je {join:#x}")
        pcs = guard(block, mode)
        need(len(pcs) == 228, "validator-only instructions")
        regions.append(pcs)
    labels = [{pc:n for n, pc in enumerate(pcs+[j,e])} for pcs,j,e in zip(regions, joins, exits)]
    diffs = {}
    stack, branches, sites, rip_pairs = [], [], [], []
    exact = 0
    for n, (p, q) in enumerate(zip(*regions)):
        x, y = ops[0][p], ops[1][q]
        need(x.mnemonic == y.mnemonic, f"operation {n}")
        exact += x.bytes == y.bytes
        if x.mnemonic != "jmp":
            need(labels[0][p+x.size] == labels[1][q+y.size], f"fallthrough {n}")
        if x.mnemonic.startswith("j"):
            need(labels[0][direct(x)] == labels[1][direct(y)], f"branch {n}")
            branches.append([n, x.mnemonic, labels[0][direct(x)]])
        elif x.mnemonic == "call":
            need(call(c, x) == call(c, y), f"call {n}")
            sites.append([n, p, q, *call(c, x)])
        elif rip(x):
            a, b = rip(x), rip(y)
            need(b and x.op_str.split("[rip")[0] == y.op_str.split("[rip")[0], f"RIP form {n}")
            rip_pairs.append([n, a, b])
            if a != b:
                if c.location(a):
                    need(c.location(a) == c.location(b), f"Location {n}")
                    diffs[n] = c.location(a)
                elif n in (192, 199, 221):
                    length = {192:180, 199:26, 221:28}[n]
                    for block, reg in zip(ops, regions):
                        expect(block, reg[n+(2 if n == 192 else 4)], f"mov esi, {length:#x}")
                    data = c.data(a, length)
                    need(data == c.data(b, length), f"panic text {n}")
                    diffs[n] = data.decode()
                else:
                    need(n in (200, 222), f"unclassified data {n}")
                    u, v = vtable(c, a), vtable(c, b)
                    need(u[1:] == v[1:] == [8, 8, 0x1457040] and
                         c.body(u[0]) == c.body(v[0]), "error tables")
                    diffs[n] = [u, v, sha(c.body(u[0]))]
        elif x.op_str != y.op_str:
            # The offsets are recorded, including stack slot reuse. This tests only operand form.
            pattern = r"\[rsp \+ (0x[0-9a-f]+)\]"
            need(re.sub(pattern, "[rsp]", x.op_str) == re.sub(pattern, "[rsp]", y.op_str),
                 f"other operand {n}")
            stack.append([n, int(re.search(pattern, x.op_str)[1],16),
                          int(re.search(pattern, y.op_str)[1],16)])
    need(diffs[193] == "node/src/hl_node.rs:453:17" and diffs[192].endswith(
        "write_user_clearinghouse_states.is_none()"), "assertion")
    return dict(regions=[ranges(block, reg) for block,reg in zip(ops,regions)],
                instructions=len(regions[0]), identical=exact, stack_offsets=stack,
                branch_indices=branches, calls=sites, rip=rip_pairs, distinct_data=diffs)


def ranges(ops, region):
    result = []
    for pc in region:
        if not result or result[-1][1] != pc:
            result.append([pc, pc])
        result[-1][1] += ops[pc].size
    return result
