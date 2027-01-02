"""Verify #115 InfoRequest query ownership, without running any captured code."""
import hashlib
import json
import struct
import sys
from collections import Counter
from functools import cache
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit("run without -O")
def sha(x):
    return hashlib.sha256(x).hexdigest()

node = Path("artifacts/node/115/hl-node").read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not (sha(node) == digest):
    raise AssertionError()
sections, index = unwind_index(node)
_, records = eh_frame_records(node, sections)
indexed = {(e["start"], e["fde"]) for e in index}
bounds = {e["start"]: e["end"] for e in records if (e["start"], e["fde"]) in indexed}
by_name = {s["name"]: s for s in sections}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
items = Path("research/work-items")
info = json.loads((items / "RE-012-i3921-info-api-reference-placements/linked-comparison.json").read_bytes())
base = json.loads((items / "RE-001-node115-lock-scope-references/comparison.json").read_bytes())
if not (base["target_sha256"] == info["target"]["sha256"] == digest):
    raise AssertionError()
prior = {r["start"]: r for r in info["records"] + base["records"]}
rejects = {int(k, 16): v for k, v in base["rejected"].items()}
frames = {}
sites = {"box": set(), "scope": set(), "qualified": set(), "rejected": set()}


def read(section, va, n):
    s = by_name[section]
    off = va - s["address"]
    if not (0 <= off <= s["size"] - n):
        raise AssertionError()
    start = s["offset"] + off
    return node[start:start+n]


def word(va):
    return struct.unpack("<Q", read(".data.rel.ro", va, 8))[0]


rela = by_name[".rela.dyn"]
rel = {va: dst for va, typ, dst in struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"])) if typ == 8}


def table(va, n):
    return [va + k for k in struct.unpack(f"<{n}i", read(".rodata", va, 4*n))]


def one(values):
    result, = values
    return result


def rip(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return i.address + i.size + op.mem.disp


def direct(i):
    if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm


@cache
def code(a):
    b = bounds[a]
    raw = read(".text", a, b-a)
    frames[a] = (b, sha(raw))
    ops = list(md.disasm(raw, a))
    if not (sum(i.size for i in ops) == b-a):
        raise AssertionError()
    return ops


@cache
def lookup(a):
    return {i.address: i for i in code(a)}


def flow(a, start):
    # Follow both sides of ordinary branches, with calls treated as returning.
    instructions = lookup(a)
    todo, seen = [start], {}
    while todo:
        va = todo.pop()
        if va in seen:
            continue
        i = seen[va] = instructions[va]
        if i.mnemonic.startswith("j"):
            if not (i.operands[0].type == X86_OP_IMM):
                raise AssertionError()
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2"):
            todo.append(va + i.size)
    return list(seen.values())


def mask(a, i, role):
    record = rejects.get(a) or prior[a]
    if a in rejects:
        if not (record["comparison"]["non_relocation_difference_offsets"] == [31, 32]):
            raise AssertionError()
    else:
        if role == "qualified":
            if not (record["comparison"]["relocation_qualified"]):
                raise AssertionError()
        if not (record["target_body_sha256"] == frames[a][1]):
            raise AssertionError()
    # Offsets point to a displacement field, not the instruction's first byte.
    kind = 2 if i.mnemonic == "lea" else 4
    va = i.address + (i.disp_offset if kind == 2 else i.imm_offset)
    field = one(r for r in record["relocations"] if r["offset"] == va-a)
    if not ((field["kind"], field["addend"], field.get("width", 4)) == (kind, -4, 4)):
        raise AssertionError()
    sites[role].add(va)


def check_table(a, j, ops, dest):
    dispatch = lookup(a)
    for pc, text in ops.items():
        i = dispatch[pc]
        if not (f"{i.mnemonic} {i.op_str}" == text):
            raise AssertionError()
    if not (rip(dispatch[j]) == dest):
        raise AssertionError()


VALUE, HANDLER, CONVERT, HTTP = 0x273bf30, 0x29738e0, 0x2f00c30, 0x2e3ed10
POLL = "qword ptr [rax + 0x18]"
check_table(VALUE, 0x273bf5f, {
    0x273bf43: "movabs r15, 0x8000000000000005", 0x273bf4d: "mov rax, qword ptr [rsi]",
    0x273bf50: "lea rcx, [rax + r15]", 0x273bf54: "add rcx, -4", 0x273bf58: "sar rax, 0x3f",
    0x273bf5c: "and rax, rcx", 0x273bf66: "movsxd rax, dword ptr [rcx + rax*4]",
    0x273bf6a: "add rax, rcx", 0x273bf6d: "jmp rax"}, 0x5f45d0)
check_table(HANDLER, 0x2973988, {
    0x297396d: "mov rax, qword ptr [rbx + 0x60]", 0x2973971: "movabs rcx, 0x8000000000000000",
    0x297397b: "add rcx, rax", 0x297397e: "inc rcx", 0x2973981: "sar rax, 0x3f",
    0x2973985: "and rax, rcx", 0x297398f: "movsxd rax, dword ptr [rcx + rax*4]",
    0x2973993: "add rax, rcx", 0x2973996: "jmp rax",
    0x2975c0c: "mov qword ptr [r14], r13", 0x2975c58: "mov byte ptr [rbx + 0xb3], al"}, 0x600060)
check_table(CONVERT, 0x2f00c52, {
    0x2f00c3f: "mov rax, qword ptr [rsi]", 0x2f00c42: "sub rax, 2",
    0x2f00c46: "mov ecx, 0x15", 0x2f00c4b: "cmovae rcx, rax",
    0x2f00c59: "movsxd rcx, dword ptr [rax + rcx*4]", 0x2f00c5d: "add rcx, rax",
    0x2f00c60: "jmp rcx"}, 0x642598)
check_table(HTTP, 0x2e401f7, {
    0x2e3fb58: "call 0x273bf30", 0x2e4021a: f"call {POLL}",
    0x2e40225: "cmp r12, 0x3a", 0x2e403ee: "cmp r12d, 0x39",
    0x2e403f2: "jne 0x2e4040b", 0x2e4040b: "mov qword ptr [rsp + 0xab8], r12",
    0x2e404c3: "lea rsi, [rsp + 0xab8]"}, 0x6441e80)
if not (rel[0x6441e98] == HANDLER and rel[rip(lookup(HTTP)[0x2e404cb])] == CONVERT):
    raise AssertionError()
if not (rip(lookup(HANDLER)[0x29738fe]) == 0x5fff80):
    raise AssertionError()
values, arms = table(0x5f45d0, 55), table(0x600060, 55)
resumes, convert = table(0x5fff80, 56), table(0x642598, 55)


def name(n, start):
    ops = flow(VALUE, start)
    j = one(j for j, i in enumerate(ops) if direct(i) == 0x26ec2b0)
    key, value, out, klen, vlen = ops[j-5:j]
    if not (key.op_str.startswith("rsi,") and read(".rodata", rip(key), 4) == b"type"):
        raise AssertionError()
    if not (value.op_str.startswith("rcx,") and out.op_str == "rdi, rsp"):
        raise AssertionError()
    if not (klen.op_str == "edx, 4" and vlen.op_str.startswith("r8d,")):
        raise AssertionError()
    label = read(".rodata", rip(value), vlen.operands[1].imm)
    slot = 0x643a9e0 + 16*n
    if not (label == read(".rodata", rel[slot], word(slot+8))):
        raise AssertionError()
    return label.decode("ascii")


def vtables(ops):
    return [i for i in ops if i.mnemonic == "lea" and i.op_str.startswith("rax,")
            and (v := rip(i)) and rel.get(v) in bounds and rel.get(v+24) in bounds
            and word(v+16) == 8 and word(v+8) > 0]


def poll_edge(a, i):
    # Follow the initial poll, including the backwards second poll of settledOutcome.
    at = lookup(a)
    pc = i.address + i.size
    for _ in range(15):
        op = at[pc]
        if op.mnemonic == "call":
            if not (op.op_str == POLL):
                raise AssertionError()
            return pc
        if not (op.mnemonic in ("mov", "lea", "jmp") and not op.op_str.startswith("rax,")):
            raise AssertionError()
        pc = direct(op) or pc + op.size
    raise AssertionError(hex(i.address))



def guard(scope):
    # In both the diagnostic and bypass paths the application is the same.
    jumps = [i for i in code(scope) if direct(i) in bounds]
    dst = one(y for y, n in Counter(map(direct, jumps)).items() if n == 2)
    pair = [i for i in jumps if direct(i) == dst]
    if not ([i.mnemonic for i in pair] in (["call", "call"], ["jmp", "call"])):
        raise AssertionError()
    result = "outside"
    if scope in prior or scope in rejects:
        result = "rejected" if scope in rejects else "qualified"
        for i in pair:
            mask(scope, i, result)
    ops = code(dst)
    j = one(j for j, k in enumerate(ops) if k.mnemonic == "lock cmpxchg")
    cas = ops[j]
    ptr, load = ops[j-15:j-13]
    if not (ptr.mnemonic == "lea" and ptr.operands[1].mem.disp == 0x6a8):
        raise AssertionError()
    if not (load.op_str == "rax, qword ptr " + ptr.op_str.split(", ")[1]):
        raise AssertionError()
    if not (cas.op_str == f"qword ptr [{ptr.op_str.split(',')[0]}], rcx"):
        raise AssertionError()
    if not ([k.op_str for k in ops[j-13:j-7]] == ["ecx, eax", "ecx, 8", "ecx, 3", "rax, -0x10", "dl", "dl, cl"]):
        raise AssertionError()
    if not ([k.mnemonic for k in ops[j-13:j-7]] == ["mov", "and", "shr", "cmp", "setae", "or"]):
        raise AssertionError()
    if not (rel[rip(ops[j-3])] == 0x5bb1a60 and ops[j-1].op_str == "rcx, [rax + 0x10]"):
        raise AssertionError()
    if not (ops[j-7].operands[0].imm == ops[j-1].address):
        raise AssertionError()
    releases = [j for j, k in enumerate(ops) if k.mnemonic == "lock xadd"]
    if not (releases):
        raise AssertionError()
    for j in releases:
        reg = ops[j].op_str.split(", ")[1]
        if not (any(k.mnemonic == "mov" and k.op_str == f"{reg}, 0xfffffffffffffff0" for k in ops[j-3:j])):
            raise AssertionError()
    return [scope, result, pair[0].address, pair[1].address, dst, cas.address]


def queries(first, adapter=()):
    ops = code(first)
    vts = vtables(ops)
    # These nine request arms use one additional adapter before line 127.
    if not any(rip(i) == 0x64434d0 for i in ops):
        if not (not adapter and 1 <= len(vts) <= 2):
            raise AssertionError()
        for i in vts:
            v = rip(i)
            yield from queries(rel[v+24], (first, v, poll_edge(first, i)))
        return
    i = one(vts)
    slot = rip(i)
    j = one(j for j, k in enumerate(ops) if rip(k) == 0x64df480)
    if not (ops[j-1].op_str == "edi, " + hex(word(slot+8))):
        raise AssertionError()
    mask(first, i, "box")
    inner = rel[slot+24]
    child = code(inner)
    if not ([rip(k) for k in child if rip(k) in (0x6442de0, 0x6442df8)] == [0x6442de0, 0x6442df8]):
        raise AssertionError()
    call = one(k for k in child if direct(k) in bounds)
    mask(inner, call, "scope")
    yield list(adapter or ("-", "-", "-")) + [
        first, i.address, slot, poll_edge(first, i), inner, call.address, *guard(direct(call))]


def response(ops):
    tags = [i for i in ops if i.mnemonic == "mov" and i.op_str.startswith("r13d,") and i.operands[1].type == X86_OP_IMM]
    success = [i for i in tags if i.operands[1].imm != 57]
    if success:
        set_tag = one(success)
        tag = set_tag.operands[1].imm
        idx = tag - 2
    else:
        # userFees passes the first qword through. The handler only excludes 2.
        # Follow the two low ready values, without classifying arbitrary memory.
        set_tag = one(i for i in ops if i.op_str == "r13, qword ptr [rsp + 0x70]")
        if not (any(i.mnemonic == "cmp" and i.op_str == "r13, 2" for i in ops)):
            raise AssertionError()
        tag, idx = "0/1", 21
    if not (0 <= idx < 55 and any(i.address == 0x2975c0c for i in ops)):
        raise AssertionError()
    dest = convert[idx]
    body = one(i for i in flow(CONVERT, dest) if direct(i) and 0x2ef0000 <= direct(i) < CONVERT)
    code(direct(body))
    errors = int(any(i.operands[1].imm == 57 for i in tags))
    return [set_tag.address, str(tag), str(errors), dest, body.address, direct(body)]


def route(n, arm):
    ops = flow(HANDLER, arm)
    nxt = [i.operands[1].imm for i in ops if i.mnemonic == "mov" and i.op_str.startswith("al, ") and i.operands[1].imm > 1]
    vts = vtables(ops)
    prefix = [str(n), name(n, values[n]), arm]
    reply = response(ops)
    if not nxt:
        if not (n in (5, 13) and not vts):
            raise AssertionError()
        call = one(i for i in ops if i.mnemonic == "call" and rip(i) != 0x64df508)
        entry = direct(call) or rel[rip(call)]
        code(entry)
        if n == 13:
            if not (entry == 0x2f16100 and direct(lookup(entry)[0x2f16154]) == 0x2ee6460):
                raise AssertionError()
            tail = ["-"] * 6
        else:
            tail = guard(entry)
        yield prefix + ["direct", call.address, entry, "-", "-"] + ["-"] * 9 + tail + reply
        return
    state = one(nxt)
    if not (any(i.op_str == "qword ptr [r14], 0x3a" for i in ops)):
        raise AssertionError()
    if vts:
        v = one(vts)
        entry = rel[rip(v)+24]
        site = poll_edge(HANDLER, v)
        kind, target = "boxed", rip(v)
        if not (any(i.op_str == "qword ptr [rbx + 0xd8], rax" for i in ops)):
            raise AssertionError()
    else:
        kind = "inline"
        site, target = next((i.address, direct(i)) for i in ops if i.mnemonic == "call")
        entry = target
    branch = flow(HANDLER, resumes[state])
    if not (any(i.address == site for i in branch)):
        raise AssertionError()
    if not (any(i.mnemonic == "mov" and i.op_str.startswith("al, ") and i.operands[1].imm == state for i in branch)):
        raise AssertionError()
    for chain in queries(entry):
        yield prefix + [kind, site, target, str(state), resumes[state]] + chain + reply


for location, line in [(0x6442df8, 81), (0x6442de0, 82), (0x64434d0, 127), (0x6441ea0, 156)]:
    if not (read(".rodata", rel[location], word(location+8)) == b"info_server/src/abci_state_info_handler.rs"):
        raise AssertionError()
    if not (struct.unpack("<I", read(".data.rel.ro", location+16, 4))[0] == line):
        raise AssertionError()

heading = ("index wire arm mode poll_or_call vt_or_direct state resume adapter next_vt next_poll "
           "box_poll vt_lea inner_vt slot_call inner_poll scope_call scope prior transfer_a transfer_b "
           "guard cmpxchg result_site tag error57 response_arm body_call body").split()
rows = [r for n, a in enumerate(arms) for r in route(n, a)]
if not (len(rows) == 57 and all(len(r) == len(heading) for r in rows)):
    raise AssertionError()



def expect(a, pc, text):
    i = lookup(a)[pc]
    if not (f"{i.mnemonic} {i.op_str}" == text):
        raise AssertionError((hex(pc), text))


def position():
    # Link the query to the producer and the optional candidate scan.
    if not (one(r for r in rows if r[1] == "clearinghouseState")[21] == 0x2a46df0):
        raise AssertionError()
    edges = [
        (0x2a46df0, (0x2a46fa1, 0x2a47368), 0x297bb50),
        (0x297bb50, (0x297bbf5,), 0x2b91f90),
        (0x2b91f90, (0x2b9227a,), 0x2370ff0),
        (0x2370ff0, (0x2371073, 0x23712c5), 0x238ddb0),
        (0x2370ff0, (0x2371089, 0x23712df), 0x2c7fd80),
    ]
    for a, pcs, target in edges:
        if not ({i.address for i in flow(a, a) if direct(i) == target} == set(pcs)):
            raise AssertionError()
        for pc in pcs:
            expect(a, pc, f"call {target:#x}")
        code(target)
    call = lookup(0x2c7fd80)[0x2c80135]
    if not (call.mnemonic == "call" and rip(call) == 0x64e7f28 and rel[0x64e7f28] == 0x2f063f0):
        raise AssertionError()
    code(0x2f063f0)


def market():
    # Constant construction, iterator chaining and u64-to-f64 scaling.
    a = 0x2f16100
    if not (one(r for r in rows if r[1] == "maxMarketOrderNtls")[5] == a):
        raise AssertionError()
    if not (rel[rip(lookup(HANDLER)[0x29763d4])] == a):
        raise AssertionError()
    get = lookup(a)
    for pc, text in {
        0x2f16108: "mov qword ptr [rsp + 8], 1", 0x2f16111: "mov qword ptr [rsp + 0x10], 0",
        0x2f1611a: "mov qword ptr [rsp + 0x18], 1", 0x2f16132: "mov qword ptr [rsp + 0x28], rax",
        0x2f1613e: "mov qword ptr [rsp + 0x30], rax", 0x2f1614a: "mov qword ptr [rsp + 0x38], rax",
        0x2f1614f: "lea rsi, [rsp + 8]", 0x2f16154: "call 0x2ee6460",
    }.items():
        expect(a, pc, text)
    lo, hi = rip(get[0x2f16137]), rip(get[0x2f16143])
    if not (hi-lo == 48):
        raise AssertionError()
    data = list(struct.iter_unpack("<B7xQ", read(".rodata", lo, hi-lo)))
    data.append((get[0x2f16123].operands[1].imm, get[0x2f16128].operands[1].imm))
    scale = 0x2ee6460
    s = lookup(scale)
    for pc, text in {
        0x2ee6474: "mov r15, qword ptr [rsi + 0x28]", 0x2ee6489: "mov rax, qword ptr [r14 + 0x30]",
        0x2ee6490: "shr rax, 4", 0x2ee6610: "movzx r9d, byte ptr [r15 + r8 - 0x18]",
        0x2ee6616: "movsd xmm3, qword ptr [r15 + r8 - 0x10]", 0x2ee661d: "unpcklps xmm3, xmm0",
        0x2ee6620: "subpd xmm3, xmm1", 0x2ee662c: "addsd xmm4, xmm3",
        0x2ee6630: "divsd xmm4, xmm2", 0x2ee665f: "divsd xmm4, xmm2",
        0x2ee666e: "add r8, 0x20", 0x2ee668b: "movzx esi, byte ptr [r15 + rdx]",
        0x2ee6690: "movsd xmm0, qword ptr [r15 + rdx + 8]", 0x2ee66cb: "inc rcx",
        0x2ee66df: "movzx edx, byte ptr [r14 + 0x18]", 0x2ee66e4: "movsd xmm0, qword ptr [r14 + 0x20]",
        0x2ee6714: "mov byte ptr [rax + rsi], dl", 0x2ee6717: "movsd qword ptr [rax + rsi + 8], xmm1",
        0x2ee671d: "inc rcx", 0x2ee6725: "mov qword ptr [rbx + 0x10], rcx",
    }.items():
        expect(scale, pc, text)
    if not (struct.unpack("<Q", read(".rodata", rip(s[0x2ee65f3]), 8))[0] == 0x4530000043300000):
        raise AssertionError()
    if not (struct.unpack("<2Q", read(".rodata", rip(s[0x2ee65fb]), 16)) == (0x4330000000000000, 0x4530000000000000)):
        raise AssertionError()
    unit, = struct.unpack("<d", read(".rodata", rip(s[0x2ee6603]), 8))
    if not (unit == 1e6 and rip(s[0x2ee66b2]) == rip(s[0x2ee6705]) == rip(s[0x2ee6603])):
        raise AssertionError()
    # The builder emits an array of [unsigned byte, quoted amount] records.
    expect(HANDLER, 0x29763ef, "mov r13d, 0x10")
    if not (convert[14] == 0x2f00e49):
        raise AssertionError()
    expect(CONVERT, 0x2f00e58, "call 0x2ef6820")
    expect(0x2ef6820, 0x2ef6871, "call 0x2eb1920")
    expect(0x2ef6820, 0x2ef6b08, "mov word ptr [r14 + 0x88], 0xc8")
    writer = 0x2eb1920
    for pc in (0x2eb1981, 0x2eb1afe):
        expect(writer, pc, "movzx eax, byte ptr [r14]")
    for pc in (0x2eb1a3d, 0x2eb1bd7):
        expect(writer, pc, "call 0x2edf980")
    delimiters = [0x2eb1952, 0x2eb1976, 0x2eb1a2f, 0x2eb1a5b, 0x2eb1ad4, 0x2eb1af3, 0x2eb1bc2, 0x2eb1bf9, 0x2eb1a82]
    if not (bytes(lookup(writer)[pc].operands[1].imm for pc in delimiters) == b"[[,],[,]]"):
        raise AssertionError()
    for pc in (0x2edf9b5, 0x2edf9db):
        expect(0x2edf980, pc, "mov byte ptr [rax + rsi], 0x22")
    if not (rel[rip(lookup(0x2edf980)[0x2edf995])] == 0x44a61d0):
        raise AssertionError()
    expect(0x2edf980, 0x2edf9c9, "call 0x2ecabd0")
    if not (read(".rodata", rip(lookup(0x44a61d0)[0x44a61f6]), 8).hex() == "c5200000700a0000"):
        raise AssertionError()
    expect(0x44a61d0, 0x44a6236, "cmp word ptr [r14 + rax - 2], 0x302e")
    if not (all(0 < amount < 2**53 and amount % unit == 0 for _, amount in data)):
        raise AssertionError()
    return json.dumps([[k, f"{amount/unit:.1f}"] for k, amount in data], separators=(",", ":"))


position()
target_body = market()
print(target_body, file=sys.stderr)


# Keep controls analytical. Change table selection or a decoded slot on a private
# copy of the map. No instruction is executed or altered in the captured ELF.
if not (rip(lookup(0x2744200)[0x2744a89]) == 0x643a9e0):
    raise AssertionError()
if not (len(set(r[1] for r in rows)) == len(set(arms)) == 55):
    raise AssertionError()
if not ({int(r[6]) for r in rows if r[6] != "-"} == set(range(3, 56))):
    raise AssertionError()
if not (len({r[21] for r in rows if r[21] != "-"}) == 55):
    raise AssertionError()
if not ({r[1] for r in rows if r[21] == "-"} == {"maxMarketOrderNtls"}):
    raise AssertionError()
if not ({r[1] for r in rows if r[24] == "0/1"} == {"userFees"}):
    raise AssertionError()
if not (len(set(r[28] for r in rows)) == 53 and len(set(r[27] for r in rows)) == 54):
    raise AssertionError()
if not (Counter({r[0]: r[3] for r in rows}.values()) == dict(boxed=48, inline=5, direct=2)):
    raise AssertionError()
if not ({k: len(v) for k, v in sites.items()} == dict(box=54, scope=54, qualified=84, rejected=24)):
    raise AssertionError()
if not (sum(info_row["remaining_count"] for info_row in info["records"]) == 210):
    raise AssertionError()
if not ({int(r[0]) for r in rows if r[25] == "1"} == {0, 3, 6, 7, 9, 11, 12, 18, 19, 31, 32, 34, 38, 40, 43}):
    raise AssertionError()


def must_fail(fn):
    try:
        fn()
    except AssertionError:
        return
    raise AssertionError("control survived")


for n in range(55):
    must_fail(lambda: name(n, values[(n+1) % 55]))
for r in {r[0]: r for r in rows if r[6] != "-"}.values():
    state = int(r[6])
    at = resumes[state]
    resumes[state] = resumes[3 + (state-2) % 53]
    must_fail(lambda: list(route(int(r[0]), r[2])))
    resumes[state] = at

# A size-compatible alternate poll would survive the vtable shape check.
# The resulting reader must still diverge from the frozen query path.
pairs = {r[1]: r for r in rows}
source = pairs["clearinghouseState"]
other = pairs["openOrders"]
if not (word(source[13]+8) == word(other[13]+8)):
    raise AssertionError()
slot = source[13]+24
rel[slot] = other[15]
alternate = one(route(7, arms[7]))
if not (alternate[21] == other[21] != source[21]):
    raise AssertionError()
rel[slot] = source[15]
if not (one(route(7, arms[7])) == source):
    raise AssertionError()
for row in rows:
    if row[3] != "direct":
        if not (row[15] == rel[row[13]+24]):
            raise AssertionError()

print("\t".join(heading))
for row in rows:
    print("\t".join(hex(k) if type(k) is int else k for k in row))
print(f"node115 sha256={digest} capstone={capstone.__version__}", file=sys.stderr)
print(f"decoded_fdes={len(frames)} frame_bytes={sum(end-a for a, (end, _) in frames.items())}", file=sys.stderr)
print("frame_digest=" + sha("".join(f"{a:x} {end:x} {h}\n" for a, (end, h) in sorted(frames.items())).encode()), file=sys.stderr)
for a in (HTTP, VALUE, HANDLER, CONVERT, 0x2a46df0, 0x297bb50, 0x2b91f90, 0x2370ff0, 0x2c7fd80,
          0x2f063f0, 0x2f16100, 0x2ee6460, 0x2ef6820, 0x2eb1920, 0x2edf980, 0x44a61d0):
    end, h = frames[a]
    print(f"0x{a:x}..0x{end:x} {end-a} {h}", file=sys.stderr)
print("request arms=55 boxed=48 inline=5 direct=2 routes=57 guards=55 distinct_body_callsites=54 distinct_builders=53", file=sys.stderr)
print("prior masked fields identified, no new placements", {k: len(v) for k,v in sites.items()}, file=sys.stderr)
print("controls: 55 wrong labels rejected, 53 wrong resumes rejected, 1 compatible poll substitution changes reader", file=sys.stderr)



if len(sys.argv) == 3:
    labels = {int(r[0]): r[1] for r in rows}
    def read_probe(dirname):
        data = (Path(dirname) / "bodies.tsv").read_bytes()
        parsed = [r.split(b"\t") for r in data.splitlines()]
        if not (len(parsed) == 55 and all(len(row) == 4 for row in parsed)):
            raise AssertionError()
        for n, (index, wire, _, _) in enumerate(parsed):
            if not (int(index) == n and wire.decode() == labels[n]):
                raise AssertionError()
        return parsed

    before, after = (read_probe(p) for p in sys.argv[1:])
    if not ([i for i in range(55) if before[i] != after[i]] == [13]):
        raise AssertionError()
    for i in [2, 3]:
        if not (before[13][i] != target_body.encode() == after[13][i]):
            raise AssertionError()
elif len(sys.argv) != 1:
    raise SystemExit("expected optional before and after probe directories")
