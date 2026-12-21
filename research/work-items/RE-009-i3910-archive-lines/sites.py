"""Static evidence for the auxiliary archive lines, including the three table paths."""
from functools import lru_cache

from roles import (BLOCK, CLOSE, DAILY, INDEX, KEY, LOOKUP, PAIR,
                   RECORD, ROLLING, ROUTES, SSSE3, q, r, require)

FORWARD = 0x5B57860
TABLES = (
    (0x5B57909, 0x57C49F0, 0x57D00B0, (0x57C4DCE, 0x57C4F63)),
    (0x5B57973, 0x57C5120, 0x5B57740, (0x57C54F8, 0x57C56B7)),
    (0x5B579AF, 0x5828A30, 0x5AF60D0, (0x5828C54, 0x5828D26)),
)


@lru_cache(None)
def opcodes(a):
    body = r.body(a)
    ins = r.decode(body)
    require(sum(op.size for op in ins) == len(body), "incomplete decode")
    return {a+op.address:op for op in ins}


def edge(a, pc):
    inst = opcodes(a)[pc]
    require(inst.mnemonic == "call" and inst.bytes[0] == 0xE8 and inst.size == 5, "direct call")
    return r.destination(r.body(a), a, pc-a+1)


def operands(a, entries):
    for off, text in entries.items():
        op = opcodes(a)[a+off]
        require(op.mnemonic+" "+op.op_str == text, f"argument at {a+off:#x}")


def paths():
    operands(FORWARD, {
        0x31:"lea rdi, [r14 + 0x2e8]", 0x4A:"mov qword ptr [rsp + 0x30], rbx",
        0x54:"lea rdx, [rsp + 0x20]", 0x5E:"mov rax, qword ptr [rbx + 0x220]",
        0x93:"lea rdi, [r14 + 0xf8]", 0xC5:"imul r13, rax, 0x150",
        0xFE:"mov qword ptr [rsp + 8], rax", 0x103:"mov qword ptr [rsp + 0x10], rbp",
        0x10D:"mov rdi, r14", 0x118:"add r15, 0x150", 0x11F:"inc rbp", 0x12B:"add r14, 0x1f0",
    })
    operands(0x57C49F0, {0x353:"mov qword ptr [rsp + 0x30], r15", 0x360:"lea rdx, [rsp + 0x10]"})
    operands(0x57C5120, {0x331:"mov qword ptr [rsp + 0x80], r15", 0x33E:"lea rdx, [rsp + 0x60]"})
    operands(0x5828A30, {0x17:"mov rbx, qword ptr [rsi + 0x220]",
                         0x17B:"mov qword ptr [rsp + 0x38], rax",
                         0x180:"mov qword ptr [rsp + 0x40], r14", 0x18A:"lea rdx, [rsp + 0x38]"})
    anchors = [(FORWARD, call, store) for call, store, _, _ in TABLES]
    anchors.extend((store, call, value) for _,store,value,sites in TABLES for call in sites)
    anchors.extend((base, site, roll) for _,base,site,roll,_ in ROUTES)
    anchors.append((0x51FC3E0, 0x51FC59B, 0x4E39E40))
    for start, site, target in anchors:
        require(edge(start,site) == target, "archive producer")
    return [dict(start=a, site=pc, target=t) for a,pc,t in sorted(anchors)]


@lru_cache(None)
def census(raw, offsets):
    mask = {k for off in offsets for k in range(off,off+4)}
    require(len(mask) == len(offsets)*4 and min(mask) >= 0 and max(mask) < len(raw), "mask")
    require(all(raw[i] == 0 for i in mask), "placeholder")
    keep = [i for i in range(len(raw)) if i not in mask]
    options = sorted(a for a, row in r.idx.items() if row["end"]-a == len(raw))
    matches = []
    for a in options:
        body = r.body(a)
        if all(raw[i] == body[i] for i in keep):
            matches.append(a)
    return dict(extent=len(raw), population=len(options), matches=matches)


def choice(choices, checks):
    candidates = [a for a in choices if all(edge(a,a+offset-1) == b for offset,b in checks)]
    require(len(candidates) == 1, "ambiguous candidate")
    return candidates[0]


def assignments(sections):
    result = {}
    for a, (raw, row) in sections.items():
        offsets = tuple(f["offset"] for f in row["relocations"])
        data = census(raw,offsets)
        require(a in data["matches"], "section missing")
        result[a] = data
    for a in (INDEX, PAIR, RECORD, BLOCK, LOOKUP, CLOSE):
        require(result[a]["matches"] == [a], "one fixed-byte match")
    # The time tuple has another candidate. Its second element is
    # determined independently by the numbered tuple.
    require(edge(RECORD, RECORD+206) == BLOCK, "numbered archive")
    require(choice(result[DAILY]["matches"], [(162,BLOCK)]) == DAILY, "clocked archive")
    # Use the other index's standalone key call in each direction.
    a = edge(INDEX,INDEX+84)
    b = edge(PAIR,PAIR+81)
    require(a == b == KEY and KEY in result[KEY]["matches"], "shared key")
    require(edge(PAIR,PAIR+225) == LOOKUP and edge(BLOCK,BLOCK+270) == CLOSE, "associated helpers")
    for clock, put in ROLLING.items():
        require(choice(result[clock]["matches"], [(317,put)]) == clock, "rollover body")
    # A file-drop helper supplies the same buffer drop that the line
    # destructor invokes. All four callers must agree on this destructor.
    buffer = edge(q.FILES,q.FILES+22)
    require(buffer == q.BUF and edge(q.LINER,q.LINER+60) == buffer, "buffer drop")
    require({edge(clock,clock+204) for clock in ROLLING} == {q.LINER}, "shared line drop")
    require(edge(KEY,KEY+180) == SSSE3, "hex kernel")
    return [dict(start=a, **result[a]) for a in sorted(result)]
