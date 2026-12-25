"""Static Storage and process-name callers. These are post-comparison checks only."""
import json
from pathlib import Path
from struct import iter_unpack, unpack_from

import capstone as cs

from capture import check, M, sha


def relocations(t):
    s = t.secs[".rela.dyn"]
    return {a: dest for a, info, dest in iter_unpack("<QQq", t.data[s["offset"]:s["offset"]+s["size"]])
            if info == 8}


def rodata(t, a, expected):
    p = t._offset(".rodata", a)
    check(t.data[p:p+len(expected)] == expected, "literal "+hex(a))


def location(t, rel, va, filename, line, column):
    p = t._offset(".data.rel.ro", va)
    check(unpack_from("<QII", t.data, p+8) == (len(filename), line, column), "location")
    rodata(t, rel[va], filename)
    return dict(address=hex(va), path_address=hex(rel[va]), filename=filename.decode(),
                line=line, column=column)


def format_sources(t):
    # These are existing complete links of the formatter and Display adapters.
    folder = M/"RE-009-i3910-format35"
    record = json.loads((folder/"comparison.json").read_bytes())
    [item] = [r for r in record["records"] if r["start"] == 0x141e3a0]
    check(item["length"] == 408 and not item["relocations"], "format source")
    sources = {"format_inner": (item["start"], {"path": str(folder/"placed.bin"),
                                               "offset": item["source_offset"],
                                               "length": item["length"],
                                               "body_sha256": item["source_body_sha256"]})}
    earlier = M/"RE-009-i3910-owned-placement/registration-witnesses.json"
    witnesses = json.loads(earlier.read_bytes())
    for key, addr in (("ref_string_display", 0x15ebba0), ("string_display", 0x155c6e0)):
        check(not witnesses[key]["fields"], "unmasked Display")
        sources[key] = addr, witnesses[key]["source"]
    result = {}
    for name, (a, src) in sources.items():
        i, n = src["offset"], src["length"]
        data = Path(src["path"]).read_bytes()[i:i+n]
        check(t.fdes[a]["end"] == a+n and sha(data) == src["body_sha256"] and
              data == t.body(a, n), "formatter and string adapters")
        result[name] = dict(start=hex(a), source=src)
    return result


def reaching_definitions(ins, functions):
    # Follow ordinary, in-FDE flow. Assume SysV nonvolatile registers across a returning call.
    # At joins keep all last writes. A path from entry with no definition would keep None.
    from collections import defaultdict, deque
    checks = {
        0x16961b0: [("r14", 0x16961c4, 0x169636a), ("r15", 0x16961c8, 0x169636d)],
        0x2433df0: [("r15", 0x2433e13, 0x2433e5d)],
        0x1560e30: [("r12", 0x1560e89, pc) for pc in (0x1560e90, 0x1560e9f, 0x1560f1e)],
        0x1560ab0: [("r15", 0x1560b19, pc)
                    for pc in (0x1560b20, 0x1560b2f, 0x1560b95, 0x1560bfb, 0x1560c05)]
    }
    proof = []
    for a, requests in checks.items():
        end = a+functions[hex(a)]["length"]
        for register in sorted({row[0] for row in requests}):
            pending = deque([(a, None)])
            writes = defaultdict(set)
            while pending:
                pc, source = pending.popleft()
                if source in writes[pc]:
                    continue
                writes[pc].add(source)
                op = ins[pc]
                if any(op.reg_name(x).startswith(register) for x in op.regs_access()[1]):
                    source = pc
                if op.mnemonic in ("ret", "ud2", "int3"):
                    continue
                if op.group(cs.CS_GRP_JUMP):
                    check(op.operands[0].type == cs.CS_OP_IMM, "indirect local jump")
                    dst = op.operands[0].imm
                    if a <= dst < end:
                        pending.append((dst, source))
                    if op.mnemonic == "jmp":
                        continue
                if pc+op.size < end:
                    pending.append((pc+op.size, source))
            for reg, definition, use in requests:
                if register == reg:
                    check(writes[use] == {definition} and
                          any(ins[use].reg_name(x) == reg for x in ins[use].regs_access()[0]),
                          "unique register producer "+hex(use))
                    proof.append(dict(start=hex(a), register=reg, definition=hex(definition),
                                      use=hex(use), visited_instructions=len(writes)))
    return proof



def callers(t, d, roots):
    r = relocations(t)
    ins, functions, marks, pads = {}, {}, {}, []
    for a in (0x1560e30, 0x1560ab0, 0x1570bf0, 0x1569a40, 0x16961b0, 0x1696780, 0x1697d00,
              0x1696730, 0x1697a60, 0x2433df0):
        n = t.fdes[a]["end"]-a
        code = t.body(a, n)
        steps = list(d.disasm(code, a))
        check(steps[-1].address + steps[-1].size == a+n, "caller boundaries")
        ins.update((op.address, op) for op in steps)
        functions[hex(a)] = dict(length=n, fde=hex(t.frame(a)["fde"]), sha256=sha(code))

    def at(pc, mnemonic, operands=None):
        op = ins[pc]
        check(op.mnemonic == mnemonic and (operands is None or op.op_str == operands), hex(pc))
        marks[pc] = dict(pc=hex(pc), asm=op.mnemonic+" "+op.op_str, raw=op.bytes.hex())
        return op

    def seq(pc, *lines):
        for line in lines:
            mnemonic, _, args = line.partition(" ")
            op = at(pc, mnemonic, args)
            pc += op.size
        return pc

    def rip(pc, mnemonic, address, reg=None, resolved=None):
        op = at(pc, mnemonic)
        [m] = [v.mem for v in op.operands if v.type == cs.CS_OP_MEM]
        check(m.base == cs.x86.X86_REG_RIP and not m.index and
              op.address + op.size + m.disp == address, "RIP destination "+hex(pc))
        if reg:
            check(op.reg_name(op.operands[0].reg) == reg, "destination register")
        marks[pc].update(address=hex(address))
        if resolved is not None:
            check(r[address] == resolved, "RELATIVE "+hex(address))
            marks[pc].update(relative=hex(resolved))

    def landing(a, pc, dest):
        [site] = [v for v in t.frame(a)["sites"] if v[0] <= pc-a < v[0]+v[1]]
        check(a+site[2] == dest and dest in ins and site[3] == 0, "cleanup landing")
        pads.append(dict(start=hex(a), call=hex(pc), lsda=hex(t.frame(a)["lsda_va"]),
                         site=site, landing=hex(dest)))

    # Labels here identify concrete argument and error paths, not a global census.
    rodata(t, 0x47b3e2, b"OwnedDbDir")
    seq(0x16961c1, "mov rbx, rdi", "mov r14, qword ptr [rdi + 8]", "mov r15, qword ptr [rdi + 0x10]")
    rip(0x1696356, "lea", 0x47b3e2, "rsi")
    seq(0x169635d, "lea rdi, [rsp + 0x118]", "mov edx, 0xa", "mov rcx, r14", "mov r8, r15")
    rip(0x1696370, "call", 0x64e11e0, resolved=0x1560e30)
    landing(0x16961b0, 0x1696370, 0x169670a)
    rodata(t, 0x440f12, b"\xc0\x02::\xc0\0")
    for pc, reg in ((0x1560e89, "r12"), (0x1560b19, "r15"), (0x1570c11, "rax")):
        rip(pc, "lea", 0x15ebba0, reg)
    for pc in (0x1560d73, 0x1570cc9):
        rip(pc, "lea", 0x155c6e0, "rax")
    calls = []
    for template, sp, fmt, tree, key, call, role in (
            (0x1560ea4, 0x50, 0x1560eb5, 0x1560ebb, 0x1560ec2, 0x1560ec7, "insert"),
            (0x1560b34, 0x70, 0x1560b45, 0x1560b4b, 0x1560b52, 0x1560b5a, "insert"),
            (0x1560c0a, 0x70, 0x1560c1b, 0x1560c21, 0x1560c28, 0x1560c2d, "insert"),
            (0x1570c2c, 8, 0x1570c3d, 0x1570c51, 0x1570c58, 0x1570c60, "remove")):
        slot = f"[rsp + {str(sp) if sp < 10 else hex(sp)}]"
        rip(template, "lea", 0x440f12, "rsi")
        at(template+7, "lea", "rdi, "+slot)
        rip(fmt, "call", 0x64df6e8, resolved=0x141e3a0)
        rip(tree, "lea", 0x64ffe68, "rdi")
        temp = {0x1560b52: "r14", 0x1570c58: "rbx"}.get(key)
        args = (["lea "+temp+", "+slot, "mov rsi, "+temp] if temp else ["lea rsi, "+slot])
        check(seq(key, *args) == call, "tree key flow")
        at(call, "call", hex(roots[role]))
        calls.append(dict(pc=hex(call), role=role, key_slot=slot, format=hex(fmt), tree=hex(tree)))

    # Same one-byte mutex in the fast and slow paths. Check both sides of the suffix decision.
    for pc in (0x1560e54, 0x1560ed4, 0x1560ad9, 0x1560b65, 0x1560bc9, 0x1560c38,
               0x1570c47, 0x1570c6b):
        rip(pc, "lock cmpxchg", 0x64ffe60)
        check(ins[pc].operands[0].size == 1, "one-byte mutex")
    for pc in (0x1560eff, 0x1560c9b, 0x1560cc6, 0x1570ca7):
        rip(pc, "call", 0x64e01f8, resolved=0x5bb59d0)
    for pc in (0x1560f45, 0x1560caf, 0x1560cda, 0x1560d50, 0x1560db1, 0x1570cb8, 0x1570cf9):
        rip(pc, "call", 0x64e0f38, resolved=0x5bb5650)
    seq(0x1560ecc, "test al, al", "jne 0x1560f0a", "xor ecx, ecx", "mov al, 1")
    rip(0x1560f0a, "lea", 0x64ffe60, "rdi")
    at(0x1560f11, "call", "0x1569a40")
    seq(0x1569a40, "xor ecx, ecx", "mov al, 1")
    at(0x1569a44, "lock cmpxchg", "byte ptr [rdi], cl")
    rip(0x1569a4d, "jmp", 0x64e0f38, resolved=0x5bb5650)
    seq(0x1560f83, "mov qword ptr [rbx + 0x18], r15", "mov qword ptr [rbx + 0x20], r14",
        "mov qword ptr [rbx], r12", "mov qword ptr [rbx + 8], r13",
        "mov qword ptr [rbx + 0x10], r12", "mov byte ptr [rbx + 0x28], 0")
    for pc, condition in ((0x1560b5f, "je 0x1560c76"), (0x1560c32, "jne 0x1560d5b"),
                          (0x1570c65, "je 0x1570cc0")):
        end = seq(pc, "mov ecx, eax", "xor edx, edx", "mov al, 1")
        seq(end+ins[end].size, "sete al", "test cl, cl", condition)
    seq(0x1560b78, "test al, al", "je 0x1560ca6")
    at(0x1560cb5, "jmp", "0x1560b80")
    rip(0x1560b80, "call", 0x64e11d8, resolved=0x1564620)
    rip(0x1560bab, "lea", 0x439955, "rsi")
    rodata(t, 0x439955, b"\xc0\x01_\xc0\0")
    rip(0x1560bbf, "call", 0x64df6e8, resolved=0x141e3a0)
    at(0x1560c6d, "mov", "byte ptr [rbx + 0x28], 1")
    at(0x1560d31, "mov", "byte ptr [rbx + 0x28], 0")
    seq(0x1570bf5, "movups xmm0, xmmword ptr [rdi + 8]", "movups xmm1, xmmword ptr [rdi + 0x18]",
        "movups xmmword ptr [rsp + 0x40], xmm1", "movups xmmword ptr [rsp + 0x50], xmm0")
    rip(0x1570c8f, "call", 0x64df4a0, resolved=0x635de30)

    errors = []
    for msg_pc, literal, descriptor, site, line, text in (
            (0x1560f23, 0x43777f, 0x63fe438, 0x1560f36, 12, b"Singleton already created: "),
            (0x1560d7f, 0x4315c3, 0x63fe420, 0x1560d92, 34, b"SingletonSet could not register "),
            (0x1570cd5, 0x44f190, 0x63fe408, 0x1570ce8, 46, b"Singleton never created: ")):
        rip(msg_pc, "lea", literal, "rdi")
        rodata(t, literal, bytes([len(text)])+text+(b"\xc0\x02::" if line == 34 else b"")+b"\xc0\0")
        rip(msg_pc+7, "lea", descriptor, "rdx")
        rip(site, "call", 0x64df6b8, resolved=0x1680e80)
        errors.append(location(t, r, descriptor, b"base/src/singleton_set.rs", line, 13))

    # Ordinary last-strong path and the different constructor landing pad.
    rip(0x2433e13, "mov", 0x64e2100, "r15", 0x1697d00)
    seq(0x2433e45, "mov rcx, qword ptr [rsp + 0x18]", "mov rdx, qword ptr [rax + rcx*8 + 8]")
    at(0x2433e4f, "lock dec", "qword ptr [rdx]")
    seq(0x2433e53, "jne 0x2433e30", "lea rdi, [rax + rcx*8]", "add rdi, 8",
        "call r15", "jmp 0x2433e30")
    rip(0x16966ed, "call", 0x64df490, resolved=0x141e251)
    landing(0x16961b0, 0x16966ed, 0x16966f5)
    seq(0x16966f8, "lea rdi, [rsp + 0x28]", "call 0x1696780")
    at(0x1697d09, "mov", "rbx, qword ptr [rdi]")
    at(0x1696789, "mov", "rbx, rdi")
    for a, once, pad, cleanup in ((0x1697d00, 0x1697dae, 0x1697db9, 0x1697a60),
                                  (0x1696780, 0x1696811, 0x169681c, 0x1696730)):
        rip(a+12, "mov", 0x64f01d8, "eax")
        seq(a+43, "lea r15, [rbx + 0x28]", "mov rdi, r15")
        rip(a+50, "call", 0x64e10a0, resolved=0x1570bf0)
        rip(once, "call", 0x64df9f0, resolved=0x5c87d50)
        landing(a, once, pad)
        rip(cleanup+7, "call", 0x64e10a0, resolved=0x1570bf0)
    seq(0x1697dd1, "lea rdi, [rbx + 0x28]", "call 0x1697a60")
    seq(0x1696834, "add rbx, 0x28", "mov rdi, rbx", "call 0x1696730")
    return dict(functions=functions, reaching=reaching_definitions(ins, functions),
                instructions=[marks[pc] for pc in sorted(marks)],
                exceptions=pads, diagnostics=errors, key_sites=calls, format_sources=format_sources(t))

