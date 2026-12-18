"""Compare the data operands of one fall-through path per error arm."""
import struct

import capstone as cs

START, TABLE = 0x25fbb90, 0x5f0c44
# (target helper(s), object symbol substring, operation)
ROLES = [
    ([0x25bf330], "format_escaped_str_contents", "escape"),
    ([0x262cf80], "serialize_field17h6cba", "hardfork"),
    ([0x25b8c60, 0x262ca30], "serialize_field17h67b0", "round"),
    ([0x259da10, 0x262cde0], "serialize_field17hd5ad", "validator"),
    ([0x2599420, 0x262d100], "serialize_field17hc2e1", "hash"),
    ([0x25a4a60], "serialize_field17h3ae1", "text"),
    ([0x262ca60], "serialize_field17he60f", "tx"),
    ([0x262cc50], "serialize_field17hfc1c", "broadcaster"),
    ([0x262ce10], "serialize_field17hb249", "node_ip"),
    ([0x262c860], "serialize_field17hd88f", "expected_ip"),
    ([0x262cc10], "serialize_field17h3747", "n_bytes"),
    ([0x262d3b0], "SerializeStructVariant$GT$3end", "end"),
    ([0x26310e0], "serialize_raw", "hex"),
    ([0x25bd380], "Ipv4Addr$GT$9serialize", "ip"),
    ([0x2e06970, 0x25fba40], "serialize_u64", "number"),
    ([0x2317660], "extend_from_slice", "append"),
    ([0x64df508], "memcpy", "copy"),
]
IMPLICIT = {"n_bytes": 0x5f2503, "node_ip": 0x5f2449, "expected_ip": 0x5f2450,
            "broadcaster": 0x5f24a9}


def trace(md, code, offsets, operand, read, check, obj):
    ins = {i.address: i for i in md.disasm(code, 0)}
    check(sum(i.size for i in ins.values()) == len(code), "decode")
    header = list(ins.values())[:12]
    check([i.mnemonic for i in header] ==
          "push push push push sub mov mov movzx lea movsxd add jmp".split(), "dispatch")
    check([header[i].op_str for i in (7, 9, 10, 11)] ==
          ["eax, byte ptr [rdi]", "rax, dword ptr [rcx + rax*4]", "rax, rcx", "rax"], "index")
    base, source = header[6].op_str.split(", ")
    check(source == "rdi" and header[8].op_str.startswith("rcx, [rip"), source)
    for entry in offsets:
        regs, steps, events, calls = {base: ("addr", 0)}, set(), [], []
        pc = entry
        while True:
            check(pc not in steps, pc)
            steps.add(pc)
            i = ins[pc]
            pc += i.size
            op, args = i.mnemonic, i.operands
            if op == "ret":
                break
            if op == "jmp":
                check(args[0].type == cs.CS_OP_IMM, "indirect jump")
                pc = args[0].imm
                continue
            if op == "call":
                name = operand(i)
                role, = [r for addrs, label, r in ROLES if (label in name if obj else name in addrs)]
                calls.append((i.address, name, role))

                def origin(reg, kind="addr"):
                    k, v = regs[reg]
                    check(k == kind, (entry, reg, k, kind))
                    return v

                def string(n):
                    addr = origin("rsi", "literal")
                    s = addr if obj else read(addr, n)
                    check(len(s) == n, (s, n))
                    return s.decode("ascii")

                if role == "escape":
                    if not any(x.startswith("name:") for x in events):
                        events.append("name:"+string(origin("rdx", "imm")))
                    else:
                        events.append(f"str@{origin('rsi', 'load')},{origin('rdx', 'load')}")
                elif role == "append":
                    check(origin("rdx", "imm") == 1 and string(1) == "}", "append")
                    events.append("}")
                elif role == "end":
                    events.extend("}}")
                elif role == "hex":
                    n = origin("rcx", "imm")
                    check(origin("rsi", "imm") == 2*n+2, "hex buffer")
                    events.append(f"hex{n}@{origin('rdx')}")
                elif role == "number":
                    events.append(f"number@{origin('rsi' if obj else 'rdi', 'load')}")
                elif role == "ip":
                    events.append(f"ip@{origin('rdi')}")
                elif role in IMPLICIT:
                    check(read(IMPLICIT[role], len(role)) == role.encode(), role)
                    off = origin("rsi", "load" if obj and role == "n_bytes" else "addr")
                    events.append(f"fixed:{role}@{off}")
                elif role != "copy":
                    key = string(8 if role == "hardfork" else origin("rdx", "imm"))
                    if obj and role == "text":
                        off = origin("rcx", "load")-8
                        check(origin("r8", "load") == off+16, key)
                    else:
                        off = origin("rdx" if role == "hardfork" else "rcx",
                                     "load" if obj and role == "round" else "addr")
                    events.append(f"{role}:{key}@{off}")
                for r in "rax rdi rsi rdx rcx r8 r9 r10 r11".split():
                    regs.pop(r, None)
                continue
            if op in ("cmp", "test", "je", "jne", "ja", "pop", "xorps", "movaps", "movups"):
                continue
            check(op in ("lea", "mov", "inc", "add", "sub", "xor"), op)
            if args[0].type == cs.CS_OP_MEM:
                if args[0].size == 1:
                    check(i.reg_name(args[0].mem.base) == "rax" and args[1].type == cs.CS_OP_IMM, pc)
                    events.append(chr(args[1].imm))
                continue
            reg = i.reg_name(args[0].reg)
            dst = ("r"+reg[1:] if reg.startswith("e") else reg.removesuffix("d"))
            value = None
            if op in ("lea", "mov"):
                src = args[1]
                if src.type == cs.CS_OP_IMM:
                    value = "imm", src.imm
                elif src.type == cs.CS_OP_REG:
                    value = regs.get(i.reg_name(src.reg))
                else:
                    ptr = i.reg_name(src.mem.base)
                    if ptr == "rip":
                        value = "literal", operand(i)
                    elif regs.get(ptr, ("",))[0] == "addr":
                        check(not src.mem.index and src.size == 8, pc)
                        value = "addr" if op == "lea" else "load", regs[ptr][1]+src.mem.disp
            elif op in ("inc", "add") and regs.get(dst, ("",))[0] == "addr":
                check(op == "inc" or args[1].type == cs.CS_OP_IMM, pc)
                value = "addr", regs[dst][1]+(1 if op == "inc" else args[1].imm)
            if value:
                regs[dst] = value
            else:
                regs.pop(dst, None)
        yield events, calls, len(steps)


def run(folder, f, read, idx):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = read(START, idx[START]["end"]-START)
    check = f.check
    check(f.cert.destination(code, START, 26) == TABLE, "table")
    table = read(TABLE, 46*4)
    offsets = [TABLE+v-START for v in struct.unpack("<46i", table)]

    def target(i):
        return f.cert.destination(code, START, i.address+i.size-4)

    def model(sub):
        funcs = f.symbols(folder/sub)
        for addrs, label, role in ROLES:
            if role in IMPLICIT:
                (obj, sec), = [pair for n, pair in funcs.items() if label in n]
                r, _ = next(f.cert.relocations(obj, sec))
                check(r["r_info_type"] == 2 and f.contents(obj, r)[1] == role.encode(), role)
                h = addrs[0]
                site = next(i for i in md.disasm(read(h, idx[h]["end"]-h), h)
                            if i.mnemonic == "lea" and "rip" in i.op_str)
                check(site.address+site.size+site.disp == IMPLICIT[role], role)
        (elf, s), = [pair for n, pair in funcs.items() if "ConsensusError$GT$9serialize" in n]
        links = {r["r_offset"]: (r, n) for r, n in f.cert.relocations(elf, s)}
        r, name = links[26]
        check(r["r_info_type"] == 2 and r["r_addend"] == -4 and name == s.name.replace(".text.", ".rodata."), name)
        entries = []
        for r, n in f.cert.relocations(elf, elf.get_section_by_name(name)):
            check(r["r_info_type"] == 2 and r["r_offset"] == 4*len(entries) and n == s.name, n)
            entries.append(r["r_addend"]-r["r_offset"])
        check(len(entries) == 46, entries)

        def operand(i):
            r, n = links[i.address+i.size-4]
            check(r["r_addend"] == -4, n)
            if i.mnemonic == "call":
                check(r["r_info_type"] in (4, 9), n)
                return n
            check(r["r_info_type"] == 2, n)
            return f.contents(elf, r)[1]

        return entries, s.data(), list(trace(md, s.data(), entries, operand, read, check, True))

    entries, body, right = model("first")
    check((entries, body, right) == model("second"), "dispatch repeat")
    left = list(trace(md, code, offsets, target, read, check, False))
    print("arm bytes", len(code), f.cert.sha(code), len(body), f.cert.sha(body), "table", table.hex())
    for k, ((ev, calls, count), (other, sites, length)) in enumerate(zip(left, right, strict=True)):
        check(ev == other, (k, ev, other))
        print("arm", k, hex(START+offsets[k]), hex(entries[k]), count, length, " ".join(ev))
        print("edges", " ".join(f"{START+p:#x}->{d:#x}" for p, d, _ in calls),
              "object", " ".join(f"{p:#x}->{s.split('17h')[-1][:8]}" for p, s, _ in sites))
    _, control, changed = model("swapped")
    different = [k for k in range(46) if changed[k][0] != left[k][0]]
    check(control == body and different == [7, 8], different)
    print("swap control", len(control), f.cert.sha(control), different)
    bad = bytearray(code)
    check(bad[0x25fc063-START] == 32, "new_block source")
    bad[0x25fc063-START] = 8
    wrong = list(trace(md, bad, offsets, target, read, check, False))
    check([k for k in range(46) if wrong[k] != left[k]] == [16], "payload corruption")
    print("payload control", wrong[16][0])
