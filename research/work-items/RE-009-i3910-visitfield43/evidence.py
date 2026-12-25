"""Only a redacted Outside may reach these type and layout checks."""
from collections import Counter
import struct
import capstone as cs

from extract import EXTERNAL, ROWS, require
from predict import ext
from view import one
from partials import pair, series


def ins(v, a):
    return v.md.disasm(v.code(a), a)


def calls(v, a):
    for i in ins(v, a):
        if i.mnemonic not in ("call", "jmp"):
            continue
        if i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in v.e.fdes:
            yield i.address, i.operands[0].imm
        elif "rip" in i.op_str:
            p = i.address+i.size+i.disp
            yield i.address, v.rela.get(p, p)


def targets(v, a):
    return [t for _, t in calls(v, a)]


def selected(v, a, want):
    result = [(i, p) for i, p in calls(v, a) if p in want]
    require(Counter(p for _, p in result) == Counter(want), f"callee counts at {a:#x}")
    return result


def titles(v, a, title):
    # A direct reference to the serde diagnostics' string slice, not a global grep.
    result = []
    for i in ins(v, a):
        if i.mnemonic != "lea" or "rip" not in i.op_str:
            continue
        p = i.address+i.size+i.disp
        if p not in v.rela:
            continue
        try:
            j = v.e._offset(".rodata", v.rela[p])
            k = v.e._offset(".data.rel.ro", p+8)
        except ValueError:
            continue
        n = struct.unpack_from("<Q", v.e.data, k)[0]
        if n == len(title) and v.e.data[j:j+n] == title.encode():
            result.append((i.address, p, v.rela[p]))
    require(bool(result), f"missing struct name {a:#x}")
    return result


def readers(v):
    # Multiplicities include both object and sequence arms. The CStaking
    # sequence reader uses adapters for the 13th and 19th zero-based lanes.
    count, word, double = 0x3ef3110, 0x3ef2dc0, 0x3fbc520
    flag, time, stamp = 0x3fd2570, 0x3fd2100, 0x45173d0
    amount, optional, duration = 0x434eb30, 0x4515ab0, 0x451a730
    titles_by_address = {
        0x4111ac0: "GasAuction with 6", 0x40f0560: "PriorityTracker with 5",
        0x40fb430: "PriorityRateDelayParams with 6", 0x4030810: "ActionDelayer with 6",
        0x4082710: "DeterministicEma with 5", 0x40f6cb0: "DelayedActionId with 2",
        0x4004910: "CStaking with 26",
    }
    names = {hex(a): [name, titles(v, a, "struct "+name+" elements")]
             for a, name in titles_by_address.items()}
    uses = {
        0x4111ac0: {0x40a1400:2, amount:4, optional:2, count:2, 0x3fd23d0:2},
        0x40f0560: {0x40fb430:2, amount:2, 0x4518490:2, 0x411ac80:2, 0x3fce070:2},
        0x40fb430: {double:6, duration:4, flag:2},
        0x4030810: {0x3c978f0:2, 0x3c99c90:2, 0x3c780e0:2, count:4, double:2},
        0x40758a0: {stamp:2, count:2},
        0x4082710: {stamp:2, count:2, double:5},
        0x3fdede0: {word:2, count:2, flag:2, time:2},
        0x40f6cb0: {word:2, count:2},
        0x3ef45b0: {optional:1, amount:1, time:1, double:2, flag:1},
        0x3eed7f0: {optional:1}, 0x3eef3c0: {amount:1},
        stamp: {time:1}, optional: {amount:1}, duration: {double:1},
    }
    require({0x3ef45b0, 0x3eed7f0, 0x3eef3c0} <= set(targets(v, 0x4004910)),
            "CStaking object and sequence readers")
    for a in (0x4030810, 0x40758a0, 0x4082710, 0x4111ac0):
        require(word not in targets(v, a), "count/word collision")
    return dict(names=names, calls={hex(a):selected(v, a, r) for a, r in uses.items()})


def writers(v):
    evidence = {}
    layouts = {
        # source register and displacements. Option tag and payload stay distinct.
        0x5a015b0: ("r15", [16, 40, 0, 8, 48, 32, 56]),
        0x3d35550: ("r15", [136, 160, 64, 32, 40, 48, 0, 8, 56, 16, 24, 168]),
        0x4d935f0: ("rsi", [8, 0]),
        0x4d74f40: ("r15", [96, 104, 112]),
    }
    for a, (reg, offsets) in layouts.items():
        loads = [(i.address, i.mnemonic, i.op_str, i.disp) for i in ins(v, a)
                 if "["+reg in i.op_str and (a != 0x4d74f40 or i.disp >= 96)]
        if a == 0x4d935f0:
            loads = loads[:2]
        require([r[-1] for r in loads] == offsets, f"writer inputs {a:#x}")
        evidence[hex(a)] = loads
    uses = {0x5a015b0:{0x5617020:1, 0x57d00b0:4, 0x5aae2c0:1},
            0x4d935f0:{0x5307510:1, 0x57d00b0:1},
            0x3d35550:{0x4171970:1, 0x419a000:1, 0x4199450:4,
                       0x4199640:1, 0x3d34dd0:1, 0x3d517e0:2},
            0x5675fc0:{0x4d74f40:1},
            0x4d74f40:{0x52a9060:1, 0x528b320:1, 0x527ae10:1, 0x57d00b0:2, 0x4e0ee30:1},
            0x5677a50:{0x5679bf0:1}, 0x5679bf0:{0x528b320:1}}
    return dict(inputs=evidence, calls={hex(a):selected(v, a, r) for a, r in uses.items()})


def scalar_methods(v, roles):
    def method(tag):
        return v.desc[roles[tag]][3:]
    require(method(1) == method(20) == (0x14199b0, 0x14196d0) and roles[1] != roles[20],
            "qword aliases retained")
    for k, mnemonic, arg in [(1, "mov", "qword"), (2, "movsd", "qword"), (7, "movzx", "byte")]:
        i = list(ins(v, method(k)[0]))[2]
        require(i.mnemonic == mnemonic and i.op_str.endswith(arg+" ptr [rdi]"), "scalar load")
    for tag, primitive in [(3, 2), (6, 1)]:
        for a, b in zip(method(tag), method(primitive), strict=True):
            require(len(list(ins(v, a))) == 1 and targets(v, a) == [b], "both thunk destinations")
    inner = {}
    for outer, child in [(5, 4), (9, 8), (10, 3)]:
        a = method(outer)[0]
        [p] = ext(v, a)
        require(v.desc[p] == v.desc[roles[child]], "optional child methods and layout")
        parts = list(ins(v, a))
        time = outer == 9
        require(parts[2].mnemonic == "cmp" and
                parts[2].op_str == "dword ptr [rdi], "+("0" if time else "1")
                and parts[3].mnemonic == ("je" if time else "jne"), "optional tag test")
        require(time or (parts[4].mnemonic, parts[4].op_str) == ("add", "rdi, 8"),
                "optional payload offset")
        inner[outer] = p
    qty, marker = ext(v, method(4)[0])
    require(v.desc[qty] == v.desc[roles[1]] and v.desc[marker][:2] == (0, 1), "quantity wrapper")
    return dict(option_child=inner, quantity=[qty, marker])


def map_layout(v, a, stride, off):
    shape = [(i.address, i.op_str) for i in ins(v, a)
             if i.mnemonic == "lea" and i.op_str.startswith(("rax, [r13 + ", "rbp, [r13 + "))]
    require([s for _, s in shape] == [f"rax, [r13 + {stride:#x}]"] +
            [f"rbp, [r13 + {off:#x}]"]*2, "map stride and both spans")
    return shape


def maps(v, roles, user):
    # Across the entire image, intersect map-drop edges with direct calls
    # of the JSON reader. Keep the ambiguous alternatives in the record.
    functions = set(targets(v, 0x4030810))
    choices = {}
    for p, (n, z, drop, visit, ctor) in v.desc.items():
        if (n, z) != (32, 8) or not drop or drop in v.roots or visit in v.roots:
            continue
        hits = set(v.near(drop)) & functions
        if hits:
            choices[p] = sorted(hits)
    shared = roles[12]
    require(shared in choices, "disjoint map in locus")
    ctor = v.desc[shared][4]
    count, clock = roles[1], roles[8]
    queue, last = [], []
    for p in choices:
        if p in v.refs or v.desc[p][4] != ctor:
            continue
        a = v.desc[p][3]
        parts = ext(v, a)
        if len(parts) == 3 and parts[0] == clock and v.desc[parts[1]][:2] == (24, 8) and parts[2] == count:
            queue.append(p)
        if len(parts) == 3 and v.desc[parts[0]] == user and parts[1:] == [clock, count]:
            last.append(p)
    roles[11] = one(queue, "clock to vector")
    roles[13] = one(last, "user to clock")
    require(roles[13] == roles[11]+40, "adjacent external orphan tables")
    q, b, c = [v.desc[roles[j]][3] for j in (11, 12, 13)]
    key, value = ext(v, b)
    require(v.desc[key] == user and value == count and ext(v, c)[0] == key, "address map roles")
    vector = v.desc[ext(v, q)[1]][3]
    item, length = ext(v, vector)
    require(v.desc[length] == v.desc[count] and v.desc[item][:2] == (328, 8),
            "328-byte vector")
    evidence = [(i.address, i.mnemonic, i.op_str) for i in ins(v, vector) if "0x148" in i.op_str]
    require([op for _, op, _ in evidence] == ["imul", "add", "add"], "vector iteration")
    delayed = ext(v, v.desc[item][3])
    require(v.desc[delayed[2]][3] == EXTERNAL["identifier"] and delayed[0] == key
            and delayed[3] == roles[7], "delayed item id, sender and flag")
    return dict(drop_candidates=choices, ordered_visitors=[q, b, c],
                spans=[map_layout(v, q, 40, 16), map_layout(v, b, 32, 24), map_layout(v, c, 32, 20)],
                vector=vector, vector_evidence=evidence, delayed=delayed)


def trace(v, roles):
    # The priority parent and bucket roles were already retained in rayvisit42.
    # Re-run those tests solely on the redacted view.
    require(pair(v) == [roles[14], roles[15]], "historical bucket pair")
    root = series(v, ROWS["priority"], [0, 1, 2, 3])
    for k in range(4):
        roles[16+k] = root+40*k
    require(v.desc[roles[19]][3] == ROWS["rates"], "tracker -> nested delay")
    option = v.desc[roles[16]][3]
    wrapped = v.desc[one(ext(v, option), "auction vector wrapper")][3]
    vector = one(targets(v, wrapped), "auction vector")
    row = v.desc[ext(v, vector)[0]][3]
    require(v.desc[ext(v, row)[0]][3] == ROWS["auction"], "auction path")
    launch, users = {}, set()
    for a in (0x2b7f5b0, 0x54423c0):
        tables = ext(v, a)
        # LEA ordinals omit repeated descriptors. These are not slot indices.
        linked = {j:tables[j] for j in (9, 17, 26, 32, 40, 44)}
        for i, name in [(9, "staking"), (32, "delayer"), (40, "priority"), (44, "misc")]:
            require(v.desc[tables[i]][3] == (ROWS | EXTERNAL)[name], "launcher visit")
        for i, dest in [(17, ROWS["cancel"]), (26, EXTERNAL["evm"])]:
            triplet = ext(v, v.desc[tables[i]][3])
            require(len(triplet) == 3 and v.desc[triplet[1]][3] == dest, "address map values")
            users.add(v.desc[triplet[0]])
        launch[hex(a)] = linked
    user = one(users, "user method pair")
    require(user[:2] == (20, 1), "user size")
    return dict(launch=launch, auction_path=[option, wrapped, vector, row],
                rates=v.desc[roles[19]][3], user=user, maps=maps(v, roles, user))
