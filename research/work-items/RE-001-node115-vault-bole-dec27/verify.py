#!/usr/bin/env python3
"""RE-001 #3925. Static receiver and field provenance, Linux x86-64 node #115."""
import argparse
import bisect
import fnmatch
import hashlib
import json
import re
import struct
from functools import lru_cache
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, MIN, PAIR = 0x3694920, 0x36939f0, 0x36945b0
USER, RES, DIV = 0x455b7b0, 0x4556410, 0x63efec0
CHECK, LOOK = 0x36a0040, 0x369a210
PATH = b"l1/src/bole/user_state.rs"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
REG, MEM, IMM = cs.CS_OP_REG, cs.CS_OP_MEM, cs.CS_OP_IMM
log = []


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def asm(i):
    return (i.mnemonic + " " + i.op_str).strip()


def rip(i):
    for op in i.operands:
        if op.type == MEM and op.mem.base == cs.x86.X86_REG_RIP:
            return i.address + i.size + op.mem.disp


def load(root):
    global text, base, ends, starts, ptr, ro, relro, relbase
    name = "artifacts/node/115/hl-node"
    meta = json.loads((root / "provenance/artifacts.json").read_bytes())
    with (root / name).open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA and
                any(x["path"] == name and x["sha256"] == SHA for x in meta["files"]), "digest")
        elf = ELFFile(f)
        require(elf.little_endian and elf.elfclass == 64 and elf["e_machine"] == "EM_X86_64", "ELF")
        def section(n):
            s = elf.get_section_by_name(n)
            return s["sh_addr"], s.data()
        base, text = section(".text")
        rb, rodata = section(".rodata")
        ro = lambda p, n: rodata[p-rb:p-rb+n]
        relbase, relro = section(".data.rel.ro")
        ptr = {p: v for p, kind, v in struct.iter_unpack("<QQq", section(".rela.dyn")[1]) if kind == 8}
        h, hdr = section(".eh_frame_hdr")
        ef, frame = section(".eh_frame")
    require(hdr[:4] == bytes((1, 27, 3, 59)) and h+4+struct.unpack_from("<i",hdr,4)[0] == ef, "hdr")
    ends, cies = {}, set()
    for x, y in struct.iter_unpack("<ii", hdr[12:]):
        pos = h+y-ef
        size, back, off, length = struct.unpack_from("<IIiI", frame, pos)
        cies.add(pos+4-back)
        require(size >= 12 and pos+4+size <= len(frame) and h+y+8+off == h+x, "FDE")
        ends[h+x] = h+x+length
    for c in cies:
        # Both zR and zPLR here encode initial PC as pcrel/sdata4.
        aug = frame[c+9:frame.index(0, c+9)]
        require(aug in (b"zR", b"zPLR") and frame[c+(16 if aug == b"zR" else 24)] == 27, "CIE")
    starts = sorted(ends)
    require(len(starts) == struct.unpack_from("<I",hdr,8)[0] and ends[VA] == VA+649, "extents")


def body(a):
    return text[a-base:ends[a]-base]


@lru_cache(None)
def code(a):
    block = {i.address: i for i in MD.disasm(body(a), a)}
    require(sum(i.size for i in block.values()) == ends[a]-a, f"decode {a:x}")
    return block


def check(block, items):
    for p, expected in items.items():
        require(asm(block[p]) == expected, f"instruction {p:x}")


def context(root):
    work = root / "research/work-items"
    rules = work / "RE-001-node115-ownership-rules"
    row = next(s for s in (rules/"effects.tsv").read_text().splitlines() if s.startswith(hex(VA)+"\t"))
    require(row.split("\t")[1:6] == ["649","vaults","vaults","R7","weak"], "review baseline")
    ruling, = [s for s in (rules/"rules.md").read_text().splitlines() if hex(VA) in s]
    require("weak" in ruling and "R7" in ruling, "specific ruling changed")
    require(hex(VA) not in (work/"RE-001-node115-open-lead-rulings/rulings.tsv").read_text(), "revisit P")
    scopes = json.loads((root/"research/components.json").read_bytes())["components"]
    require([c["id"] for c in scopes if any(fnmatch.fnmatchcase(PATH.decode(), p)
             for p in c["patterns"])] == ["l1-shared"], "path")
    registry = json.loads((root/"research/byte-windows.json").read_bytes())
    shard = "research/byte-windows/vaults-lead.json"
    require(shard in registry["shards"] and registry["targets"]["node115"]["sha256"] == SHA, "registry")
    x, = [v for v in json.loads((root/shard).read_bytes())["windows"] if v["start"] == VA]
    require(x["target"] == "node115" and x["component"] == "vaults" and
            x["end"] == ends[VA] and x["target_body_sha256"] == digest(body(VA)), "window")
    for candidate in (x["prior_candidate"], x):
        s = candidate["source"]
        data = (root/s["path"]).read_bytes()[s["offset"]:s["offset"]+s["length"]]
        require(len(data) == 649 and digest(data) == s["body_sha256"], "registered source")
        log.append(f'prior evidence {s["path"].split("/")[-2]} raw equal {sum(a==b for a,b in zip(data,body(VA)))}/649')
    log.append(f'{shard} {x["id"]} vaults R7 weak, body SHA256 {digest(body(VA))}')


def census():
    # Only E8/E9 and RIP-relative LEA RDX candidates. Confirm instruction boundaries from FDE starts.
    callers, rings, lines = [], set(), {}
    locations = {p for p, v in ptr.items() if ro(v, len(PATH)) == PATH and
                 struct.unpack_from("<QII", relro, p+8-relbase) == (len(PATH),239,44)}
    for m in re.finditer(rb"[\xe8\xe9]|\x48\x8d\x15", text):
        k = m.end()
        dest = base+k+4+struct.unpack_from("<i", text, k)[0]
        lea = k-m.start() == 3
        if dest not in (locations if lea else (VA, USER)):
            continue
        p = base+m.start()
        a = starts[bisect.bisect_right(starts,p)-1]
        i = code(a).get(p)
        require(i and i.size == k+4-m.start(), "xref boundary")
        if lea:
            require(rip(i) == dest and asm(i).startswith("lea rdx,"), "Location load")
            lines[a] = p
        elif dest == VA:
            callers.append((a,p,asm(i)))
        else:
            rings.add(a)
    require(callers == [(0x44a9430,0x44a9687,"call 0x3694920")] and VA not in ptr.values(), "caller")
    peers = {a for a in rings if any(i.mnemonic == "mov" and
             re.search(r"qword ptr \[\w+ \+ \w+ \+ 0x58\]", i.op_str) for i in code(a).values())
             and any(i.mnemonic == "movabs" and i.operands[1].imm == 10**14 for i in code(a).values())}
    require(peers == {VA,MIN,PAIR}, "selector census")
    same = [a for a in starts if ends[a]-a == 649]
    require([a for a in same if len(code(a)) == len(code(VA))] == [VA], "equal body candidate")
    log.append(f'{len(ends)} FDEs, {len(same)} of 649 bytes, only {VA:x} has {len(code(VA))} instructions')
    log.append(f'{len(rings)} FDEs with E8/E9 to {USER:x}, indexed +58 and 10^14 in ' +
               " ".join(f"{a:x}" for a in sorted(peers)))
    require(len(lines) == 8 and len(locations) == 2, "Location set")
    log.append(PATH.decode()+":239:44 at "+ " ".join(f"{p:x}" for p in sorted(locations)))
    log.append("FDE       LEA RDX   call 36a0040  call 36939f0  call 36945b0  (0 = absent)")
    n = 0
    for a,p in sorted(lines.items()):
        c = code(a)
        calls = {ptr.get(rip(i)):q for q,i in c.items() if i.mnemonic == "call" and rip(i)}
        require(calls[CHECK]-p in (7,18) and PAIR in calls and VA not in calls, "line use")
        require(all(i.mnemonic in ("lea","mov") and not i.op_str.startswith("rdx,")
                    for q,i in c.items() if p < q < calls[CHECK]), "Location clobber")
        n += MIN in calls
        log.append(f'{a:x}   {p:x}   {calls[CHECK]:<14x}{calls.get(MIN,0):<14x}{calls[PAIR]:x}')
    require(n == 6, "minimum calls")


def canonical(s):
    return re.sub(r"^(r\d+)[dwb]$", r"\1", re.sub(r"^e", "r", s))


def trace(a, aliases, reads):
    """Track unmodified argument pointers on both successors. Reject unmodelled uses."""
    block = code(a)
    todo, seen = [(a,aliases)], set()
    args = {"rdi","rsi","rdx","rcx","r8","r9"}
    volatile = args | {"rax","r10","r11"}
    while todo:
        p, tags = todo.pop()
        key = p, frozenset(tags.items())
        if key in seen:
            continue
        seen.add(key)
        i = block[p]
        def reg(k):
            return canonical(i.reg_name(k) or "")
        read, written = i.regs_access()
        used = {reg(k) for k in read} & tags.keys()
        out = {r:t for r,t in tags.items() if r not in {reg(k) for k in written}}
        ops = i.operands
        for op in ops:
            if op.type == MEM and reg(op.mem.base) in tags:
                require(not op.mem.index and op.access == cs.CS_AC_READ and op.size == 8, "non-header use")
                tag = tags[reg(op.mem.base)]
                reads.setdefault((tag,a),set()).add((p,op.mem.disp))
                used.remove(reg(op.mem.base))
        if i.mnemonic == "xor" and i.op_str == "edi, edi":
            used.clear()  # zero idiom, no dependency on the old pointer
        if used:
            require(i.mnemonic == "mov" and all(o.type == REG and o.size == 8 for o in ops)
                    and used == {reg(ops[1].reg)}, f"pointer escape {p:x}")
            out[reg(ops[0].reg)] = tags[reg(ops[1].reg)]
        if i.mnemonic == "ret":
            require(not (tags.keys() & {"rax","rdx"}), "pointer return")
            continue
        if i.mnemonic == "call":
            dest = ops[0].imm if ops[0].type == IMM else ptr[rip(i)]
            given = {r:t for r,t in tags.items() if r in args}
            if dest in (RES, USER):
                require(a == VA and given["rdi"] == ("U" if dest == USER else "R"), "map role")
                trace(dest,tags,reads)
            else:
                require(dest == DIV and not given, "unresolved alias call")
            out = {r:t for r,t in out.items() if r not in volatile}
        if i.group(cs.CS_GRP_JUMP):
            require(ops[0].type == IMM, "indirect branch")
            todo.append((ops[0].imm,out))
        if i.mnemonic != "jmp":
            todo.append((p+i.size,out))
    require({p for p,_ in seen} >= {p for p,i in block.items() if i.mnemonic != "nop"}, "CFG coverage")


def footprint():
    reads = {}
    trace(VA, {"rsi":"U","r8":"R"}, reads)
    require(set(reads) == {("U",VA),("R",VA),("U",USER),("R",RES)}, "map paths")
    for sites in reads.values():
        require({d for _,d in sites} == {0,8,16,24}, "header boundary")
    return reads


def reader():
    # Track byte origins through the two-element sequence success blocks, never values.
    c = code(0x306f9f0)
    check(c, {0x306fa04:"mov rbx, rdi",0x30703ab:"call 0x30db2f0",0x3070401:"lea rdi, [rsp + 0x70]",
              0x3070409:"call 0x33c42b0",0x307043a:"jne 0x30708d6",0x3070970:"cmp ebp, 2",
              0x30709d4:"jmp 0x3070b94"})
    check(c,{0x306fc71:"jne 0x3071005",0x306fc84:"call 0x33c42b0",0x3070038:"jne 0x3070fa7",
             0x3070048:"call 0x30db2f0",0x3070fc5:"mov qword ptr [rsp + 0x78], 1",
             0x3071023:"mov qword ptr [rsp + 0x78], 1"})
    require([ro(rip(c[p]),1) for p in (0x3071017,0x3070fb9)] == [b"t",b"o"], "reader keys")
    st = ptr[rip(c[0x3070ca4])]
    require(ro(st,32) == b"struct UserState with 2 elements", "type")
    check(code(0x3743e90), {0x3743faa:"mov ecx, 4",0x3744004:"call 0x306f9f0"})
    check(code(0x33c42b0), {0x33c43e5:"call 0x3738070"})
    for a,p,name in [(0x3743e90,0x3743fc5,b"User"),(0x3738070,0x373813e,b"BoleToken"),
                     (0x3738070,0x373816c,b"LegMap")]:
        require(ro(rip(code(a)[p]),len(name)) == name, "map names")
    check(code(0x3738070), {0x3738131:"mov ecx, 9",0x373815f:"mov ecx, 6",0x3738173:"call 0x2f69630"})
    # Label the 32-byte second payload. Tail lanes come from separate registers and a spill.
    origin = {("rsp",0x78+k):k for k in range(32)}
    for reg,off,n in [("r13",32,8),("r15d",40,4),("r12",44,8),("rsp",52,4)]:
        origin.update({(reg,(0xb4 if reg=="rsp" else 0)+k):off+k for k in range(n)})
    def lane(op):
        if op.type == REG:
            return [(i.reg_name(op.reg),k) for k in range(op.size)]
        r, d = i.reg_name(op.mem.base), op.mem.disp
        if r == "rcx":  # LEA at 30708e9, last use at 3070935
            r,d = "rsp",d+0xc0
        return [(r,d+k) for k in range(op.size)]
    check(c,{0x30708e9:"lea rcx, [rsp + 0xc0]"})
    for p,i in c.items():
        if not (0x307040e <= p < 0x3070437 or 0x30708f1 <= p < 0x30709d4 or 0x3070baa <= p < 0x3070bd9):
            continue
        if i.mnemonic in ("cmp","jne"):
            continue
        require(i.mnemonic in ("mov","movups","movaps"), "copy path")
        dst,src = map(lane,i.operands)
        origin.update(dict(zip(dst,[origin.get(k) for k in src],strict=True)))
    require([origin.get(("rbx",k)) for k in range(56)] == list(range(56)), "reader split")


def alternative():
    # A t/o layout alone cannot provide the nested type name.
    b = code(0x36923b0)
    require([ro(rip(b[p]),1) for p in (0x369245b,0x36924a1)] == [b"o",b"t"], "writer keys")
    check(b,{0x3692479:"lea rsi, [r15 + 0x20]",0x36924bb:"mov rax, qword ptr [r15]",
             0x36925bc:"call 0x417ca30"})
    c = code(0x417ca30)
    check(c,{0x417cbfe:"lea rax, [r13 + 0x28]",0x417cc0a:"lea rbx, [r13 + 8]",
             0x417cddf:"mov ecx, 7",0x417cdf1:"mov r8, rbx",0x417cdf4:"call 0x419aaa0"})
    require(ro(rip(c[0x417cdea]),7) == b"SideMap", "writer name")
    log.append("36923b0 o+20/t+0 -> 417ca30 stride 28, 417cdea names SideMap. No LegMap inference from shape.")


def anchors():
    check(code(LOOK), {0x369a224:"mov r12, qword ptr [rdi + 0x88]",0x369a299:"mov edx, 0x14",
          0x369a26c:"lea r15, [rax - 0x30]",0x369a2b1:"add r15, 0x38",
          0x369a332:"lea rcx, [rdx + rdx*4]",0x369a336:"shl rcx, 4",0x369a33e:"add r15, 0x18",
          0x369a365:"cmovne rax, r15"})
    c = code(0x44a9430)
    require(ptr[rip(c[0x44a95da])] == LOOK, "lookup")
    check(c,{0x44a95d7:"mov rdi, r14",0x44a95e0:"mov rbx, rax",0x44a965d:"call 0x455b7b0",
             0x44a9671:"add r14, 0x58",0x44a967d:"mov rsi, rbx",0x44a9680:"xor edx, edx",
             0x44a9682:"xor ecx, ecx",0x44a9684:"mov r8, r14"})
    log.append("44a95da -> 369a210 (+88, tree stride 38, ring stride 50 value +18), 44a9687 -> RSI=row R8=base+58 EDX=ECX=0")
    log.append("306f9f0 UserState/2 t,o at 3070409 -> 33c42b0 -> 3738070 BoleToken:LegMap. Map [0,20), tail [20,38)")
    # Two different code layouts. Track the original pointer and the copy handed to both peers.
    for a,reg,res,slot,t,call,pre in [
            (0x2bb98a0,"rbp","r15",0x130,0x2bb9ad7,0x2bb9fd1,0x2bb9fff),
            (0x548ebd0,"r13","r12",0x140,0x548ede4,0x548f2d1,0x548f2ff)]:
        c = code(a)
        check(c,{t-8:f"mov qword ptr [rsp + {slot:#x}], {reg}",t:f"lea rcx, [{reg} + 0x20]",
                 t+43:"movups xmm0, xmmword ptr [rcx]",t+46:"movups xmmword ptr [rsp + 0x68], xmm0",
                 t+51:"mov rcx, qword ptr [rcx + 0x10]",t+55:"mov qword ptr [rsp + 0x78], rcx",
                 t+60:"mov qword ptr [rsp + 0x48], rax",t+73:"lea rsi, [rsp + 0x48]",
                 call:"lea rdi, [rsp + 0x48]",call+13:"mov rsi, qword ptr [rsp + 0x10]",
                 call+22:f"mov rcx, {res}",pre:"lea rdi, [rsp + 0x48]",
                 pre+5:f"mov rsi, qword ptr [rsp + {slot:#x}]",pre+21:"mov rcx, qword ptr [rsp + 0x10]"})
        require(ptr[rip(c[call+28])] == MIN and ptr[rip(c[pre+36])] == PAIR, "peer call")
        log.append(f"{a:x} tail at {t:x} -> frame+68,+78. RDI=frame+48 at {call:x},{pre:x}, RSI=original at {pre+5:x}")
    check(code(0x2bb98a0),{0x2bb98b1:"mov r12, rsi",0x2bb9960:"mov rbp, r12",0x2bb99ac:"mov rbp, r12",
          0x2bb9b46:"xor al, 1",0x2bb9b4c:"shl r15d, 4",0x2bb9b58:"mov rax, qword ptr [rbp + r15 + 8]"})
    check(code(0x548ebd0),{0x548ec25:"mov rbp, rsi",0x548ec7f:"mov r15, rbp",0x548eccc:"mov r15, rbp",
          0x548ed4a:"mov r13, r15",0x548ee53:"xor al, 1",0x548ee59:"shl r13d, 4",
          0x548ee65:"mov rax, qword ptr [r14 + r13 + 8]"})


def selectors():
    # Derive offsets from the Location-taking reserve check and two other row consumers.
    r = code(CHECK)
    check(r,{0x36a004b:"mov r14, rsi",0x36a0055:"mul qword ptr [rsi + 0x58]",
             0x36a00c2:"mov rax, qword ptr [r14 + 0x78]",0x36a00c6:"mul qword ptr [r14 + 0x60]"})
    indices = (r[0x36a0055].disp, r[0x36a00c2].disp)
    check(code(MIN),{0x3693a03:"mov ebp, edx",0x3693a0b:"mov eax, ebp",0x3693a0d:"xor al, 1",
          0x3693a0f:"movzx ebx, al",0x3693a12:"mov eax, ebx",0x3693aff:"mul r15"})
    check(code(PAIR),{0x36945c9:"mov r14, rsi",0x36945cc:"mov rbx, rdi",0x36945d9:"mov eax, r8d",
          0x36945dc:"xor al, 1",0x36945de:"movzx r12d, al",0x36945e2:"mov eax, r12d",
          0x36945ed:"mov qword ptr [rsp + 0x30], rax",0x369467c:"mov rdi, r14",
          0x36946d9:"mov ecx, r12d",0x36946e7:"mul qword ptr [rsp + 0x30]",
          0x36947fe:"mov rdi, rbx",0x3694855:"mul qword ptr [rsp + 0x30]"})
    c = code(VA)
    check(c,{0x369492e:"mov ebp, ecx",0x3694930:"mov r14, rdx",0x3694939:"mov qword ptr [rsp], rdx",
          0x3694988:"cmp r14, qword ptr [rax + rdx*8 + 0x7a0]",0x36949ff:"imul rcx, rdx, 0xb8",
          0x3694a09:"add rax, 8",0x3694a1c:"add rax, -0xb0",0x3694a2c:"mov edx, ebp",
          0x3694a2e:"xor dl, 1",0x3694a31:"movzx r12d, dl",0x3694a35:"mov edx, r12d",
          0x3694a40:"mov qword ptr [rsp], r14",0x3694a88:"cmp r14, qword ptr [rax + rdx*8 + 0x170]",
          0x3694af1:"lea rcx, [rdx + rdx*4]",0x3694af5:"lea rax, [rax + rcx*8]",
          0x3694af9:"add rax, 8",0x3694b0f:"add rax, -0x20",0x3694b1c:"mov rax, r14",0x3694b1f:"mul r10"})
    require([rip(i) for i in c.values() if rip(i)] == [0x64dfaf8], "extra RIP reference")
    for a,j,k in [(MIN,0x3693a17,[0x3693af5]),(PAIR,0x36945e8,[0x36946df,0x369484d]),
                  (VA,0x3694a3b,[0x3694b17])]:
        b = code(a)
        for p in [j]+k:
            shift = next(i for q,i in b.items() if q+i.size == p)
            load = b[p]
            require(shift.mnemonic == "shl" and load.mnemonic == "mov" and load.operands[1].size == 8
                    and canonical(MD.reg_name(load.operands[1].mem.index))
                    == canonical(MD.reg_name(shift.operands[0].reg)), "indexed load")
            delta = load.operands[1].mem.scale << shift.operands[1].imm
            require((load.disp,load.disp+delta) == (indices if p == j else (8,24)), f"lane {p:x}")
        calls = [p for p,i in b.items() if i.mnemonic=="call" and ptr.get(rip(i)) == DIV]
        require(len(calls) == len(k) == sum(asm(i)=="call 0x455b7b0" for i in b.values())
                == sum(i.mnemonic=="movabs" and i.operands[1].imm==10**14 for i in b.values()), "peers")


def controls():
    # Substitute just one re-decoded instruction after identity checks, never write the image.
    for a,p,v,test,reason in [
            (VA,0x3694aed,32,footprint,"header boundary"),
            (USER,0x455b863,32,footprint,"header boundary"),
            (0x306f9f0,0x3070bce,24,reader,"reader split"),
            (PAIR,0x369484d,16,selectors,"lane 369484d"),
            (VA,0x3694a3b,96,selectors,"lane 3694a3b"),
            (VA,0x3694b17,0,selectors,"lane 3694b17"),
            (VA,0x3694a2e,0,selectors,"instruction 3694a2e")]:
        b = code(a)
        orig = b[p]
        data = bytearray(orig.bytes)
        data[orig.disp_offset or orig.imm_offset] = v
        b[p] = next(MD.disasm(bytes(data),p))
        try:
            test()
        except ValueError as ex:
            require(str(ex) == reason, "unrelated refusal")
            log.append(f"reject {p:x} {asm(b[p])} ({ex})")
        else:
            raise ValueError(f"control accepted {p:x}")
        finally:
            b[p] = orig


EXPECTED_README_MD_EXACT = ['# RE-001 #3925 · Does 0x3694920 identify a BOLE UserState receiver?', '', '**Keep the published R7 decision.** The registry retains `vaults` weakly for', 'these 649 bytes. The best semantic lead is `l1-shared`. The new bound is that', 'every observed use of the user pointer, including the ring search, fits the', 'first 32 bytes of a 56-byte user value. A reference to the map at offset zero', 'and a reference to its enclosing state have the same address here. Neither', 'R4 nor the other [ownership rules](../RE-001-node115-ownership-rules/rules.md)', 'establishes a move. The weak row gives no proof of vaults ownership either.', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference `3a2ab957b183a2955a8848616ff36a956d078d9c`. MIT. ELF virtual addresses', 'and hex displacements, half-open ranges. Static research only.', '', '## Independent witnesses', '', '1. **Locate the split.** Follow the [named reader](../RE-001-node115-foundation-rmp-bole-rows/)', '   from `0x3743e90` (User) into `0x306f9f0`. The relocated text at the', '   `0x3070ca4` reference says `struct UserState with 2 elements`. Duplicate-key', '   paths at `0x3071017` and `0x3070fb9` distinguish `t` and `o`. The reader for', '   `t` goes through `0x33c42b0` to `0x3738070`, which passes BoleToken and LegMap.', '   On the two-element sequence success path, [verify.py](verify.py) follows the', '   individual byte origins from the second payload at frame +0x78 after', '   `0x3070409` through `0x30708d6` and `0x3070b94`. They reach output', '   [0,0x20) in order. The separate saved lanes reach [0x20,0x38).', '   A useful caution is `0x36923b0`. Its o/t writer has the same split and a', '   40-byte inner stride, yet `0x417cdea` passes **SideMap**. The layout alone', '   cannot supply a nominal LegMap identification. Whether those names refer', '   to related representations remains open.', '2. **Connect the file to actual fields.** Both relocated Locations for', '   `l1/src/bole/user_state.rs:239:44` lead to the eight functions in the', '   published R5a ruling. All eight load RDX for a call to `0x36a0040`, where', '   the reserve words +0x58 and +0x78 participate in products at `0x36a0055`', '   and `0x36a00c2..0x36a00ca`. All eight also call `0x36945b0`, six call', '   `0x36939f0`. [offline.log](offline.log) gives each site. In two layouts,', '   `0x2bb98a0` and `0x548ebd0`, the old state is saved, and the extra 16+8', '   bytes from +0x20 are copied to frame +0x68 and +0x78 above the map at', '   +0x48. The latter address goes to both helpers in RDI. The paired helper', '   gets the old pointer in RSI too. The copies corroborate one pattern.', '3. **Compare operations.** Among 19 FDEs with an E8/E9 reference to the', '   40-byte ring search `0x455b7b0`, only three also have an indexed qword', '   load at +0x58 and a 10¹⁴ immediate. For a Boolean flag, all three select', '   lane `flag XOR 1`, leg word `8 + 16*lane` and reserve word `88 + 32*lane`', '   (decimal, relative to values after the key). Their products reach the', '   same division slot `0x64dfaf8`. The check below uses the other bodies', '   independently of the disputed one.', '', '| FDE | Reserve read | Leg read | Distinction |', '|---|---|---|---|', '| 0x36939f0 | 0x3693a17 | 0x3693af5 | One user and a preselected reserve, additional threshold call |', '| 0x36945b0 | 0x36945e8 | 0x36946df, 0x369484d | Two user inputs against one reserve |', '| 0x3694920 | 0x3694a3b | 0x3694b17 | Looks up both values by the same RDX key, returns a conversion |', '', '## What the disputed body can distinguish', '', 'The only E8/E9 hit is `0x44a9687`. At `0x44a95da` the caller uses slot', '`0x64e6498` for `0x369a210` (20-byte key, store +0x88, tree value stride', '0x38, ring stride 0x50 with value at +0x18, default on miss). On the', 'conversion path RSI holds that result, R8 is store +0x58 and EDX and ECX', 'are zero. The caller itself searches the same prefix before the call.', '', 'The verifier follows register aliases of both arguments down both branch', 'successors throughout `[0x3694920,0x3694ba9)` and both search FDEs', '`0x4556410` and `0x455b7b0`. It checks coverage of every non-NOP instruction', 'and rejects unhandled pointer uses. Each pointer has six direct qword reads', 'and five more in its search, all at offsets 0, 8, 16 or 24. Tree and ring', 'backing storage is separate. With valid, disjoint storage and the normal', 'SysV register convention, changing only the 24 trailing bytes cannot affect', 'these accesses. The division call has no tagged argument. This is a static', 'pointer bound, excluding unwinding, malformed aliases and runtime behavior.', '', '**Why the lead stops here.** R1 has no name or complete UserState field set', 'in this FDE. R2–R3 do not account for the paired conversion. The map key', 'and lanes identify the BOLE operation, but even the actual lookup pointer', 'cannot distinguish a method on the outer record from a helper taking two', 'maps. The earlier [compiled probe](../RE-001-i3925-vaults-holding-value/harness/l1/src/vault_amount.rs)', 'uses exactly that second signature. The special Exchange caller test does', "not establish this receiver. R5a's line accompanies a reserve check in", 'other bodies. The disputed body has only a division-slot RIP reference.', 'There is no P ruling and no equal FDE candidate among the 32 other', '649-byte bodies, all with different instruction counts. R5 and R6 supply', 'leads only. An independent declaration or type-specific reference tying', 'this exact operation to the outer receiver would justify revisiting R4.', '', '## Provenance and replay', '', 'The [handler review](../RE-001-i3925-vaults-handler-owners/) and', '[shared-input replay](../RE-001-i3925-vaults-bole-receiver/) are prior evidence.', "The latter's rounding and missing-leg differences stand. Its comparison", '`0x3692f30` is itself R7 weak in `effects.tsv`. The active', '`research/byte-windows/vaults-lead.json` row retains the original 639/649', 'raw match and prior 649/649 placement. The separate', '[617-byte attempt](../RE-001-i3925-vaults-conversion-branches/) remains an', 'extent mismatch. No new placement, mask, match, owner edit or gate credit.', '', 'Captured on Darwin arm64 with CPython 3.12.14, Capstone 5.0.7 (x86-64', 'Intel detail) and pyelftools 0.33. The verifier cross-checks the header', 'index against PC-relative FDEs, resolves RELATIVE slots, and confirms', 'E8/E9 and RIP-relative LEA RDX hits against decoded instructions. This', 'search cannot exclude computed calls or functions without FDEs. The seven', 'in-memory controls cross the header boundary in the body and search,', "overlap the reader's tail, change a peer leg, and perturb the disputed", 'reserve, leg and side. Each must fail for its specific reason.', '', 'From the repository root after integration, or set P to the absolute packet', 'directory and add `--root "$R"` for an isolated read-only checkout R.', '', '```sh', 'P=research/work-items/RE-001-node115-vault-bole-dec27', 'python3 -B "$P/verify.py" | cmp - "$P/offline.log"', '(cd "$P" && sha256sum -c MANIFEST.sha256)', '```', '', 'The capture command was `python3 -B "$P/verify.py" --root "$R" --emit > "$P/offline.log"`.', 'Normal replay also checks the exact three-entry manifest and compares the full log.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    ap.add_argument("--emit", action="store_true", help="emit a fresh log before packaging")
    args = ap.parse_args()
    root = args.root.resolve()
    if not args.emit:
        names = ["README.md","verify.py","offline.log"]
        require((HERE/"MANIFEST.sha256").read_text() ==
                "".join(f"{digest((HERE/n).read_bytes())}  {n}\n" for n in names), "manifest")
    load(root)
    log.extend([f"{HERE.name} Linux x86-64 #115 {SHA}",
                f"Replay: python3 -B research/work-items/{HERE.name}/verify.py",
                "Python 3, Capstone x86-64 Intel, pyelftools. Capture versions in README.md.",
                "ELF VAs and displacements in hex. Static only."])
    context(root)
    census()
    reader()
    alternative()
    anchors()
    log.append("3694920..3694ba9, E8/E9 inbound 44a9687 only, zero RELATIVE slots. U=RSI R=R8.")
    for (role,a),sites in sorted(footprint().items()):
        log.append(f"{role} {a:x} header reads " + " ".join(f"{p:x}+{d:x}" for p,d in sorted(sites)))
    selectors()
    log.append("Pivot XOR 1, lane 0/1 leg +08/+18 and reserve +58/+78. Divide slot 64dfaf8.")
    for a in (MIN,PAIR,VA):
        for p,i in code(a).items():
            if (i.mnemonic=="mov" and re.search(r"\[\w+ \+ \w+ \+ (8|0x58)\]",i.op_str)
                    or i.mnemonic=="call" or (i.mnemonic=="mul" and i.op_str not in ("r12","r13"))):
                target = f" -> {ptr[rip(i)]:x}" if rip(i) else ""
                log.append(f"{p:x} {asm(i)}{target}")
    controls()
    log.append("PASS 7 controls. U+00..1f only. R4 outer receiver unresolved. No placement or owner change.")
    report = "\n".join(log)+"\n"
    if not args.emit:
        saved = (HERE/"offline.log").read_bytes()
        require(report.encode() == saved, "log replay")
    print(report,end="")


if __name__ == "__main__":
    main()
