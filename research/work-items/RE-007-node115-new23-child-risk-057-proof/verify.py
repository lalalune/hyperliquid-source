# SPDX-License-Identifier: MIT
"""Static caller/data binding. Run from repository root with Python 3."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

ROOT = Path.cwd()
CRATE = ROOT / "src/node115-risk-side-margin-swap"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER, SWAP, EXCESS = 0x2ed5b30, 0x4483920, 0x2f018d0
STATE, NET, SIZE = 0x42051d0, 0x4479470, 0x2ef3f00
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

# Original 0x4483920 comparison, independently checked against the registered
# RE-007-i3916-risk-side-margin-swap/bodies.bin and the pinned node.
SWAP_SOURCE = "6b575cc64ef675e3b1d76b7c0d073af2bd04e9d5ee2b304ceb0e2ac087bc399c"
SWAP_DIFF = [
    35, 36, 37, 38, 54, 55, 56, 121, 122, 123, 137, 138, 139, 140,
    375, 376, 378, 386, 387, 388, 389, 552, 553, 555, 560, 561, 562,
    563, 584, 585, 587, 597, 598, 599, 600, 631, 632, 634, 646, 647, 648, 649,
]
RAW_UNEQUAL = {SWAP: len(SWAP_DIFF), STATE: 13, NET: 59, SIZE: 24, EXCESS: 36}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(blob, fragment):
    elf = ELFFile(io.BytesIO(blob))
    rela, = (s for s in elf.iter_sections() if s.name.startswith(".rela.text.")
             and fragment in s.name)
    symbols = elf.get_section(rela["sh_link"])
    code = elf.get_section(rela["sh_info"])
    print(code.name, code.data().hex())
    rows = []
    for r in rela.iter_relocations():
        symbol = symbols.get_symbol(r["r_info_sym"])
        name = symbol.name or elf.get_section(symbol["st_shndx"]).name
        row = (r["r_offset"], r["r_info_type"], r["r_addend"], name)
        print("  ELF offset/type/addend/symbol", *row)
        rows.append(row)
    return code.name, code.data(), rows


def build(target, registered):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
        subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j2", "--release",
                        "--offline", "--locked", "--manifest-path", "bin/Cargo.toml",
                        "--bin", "recon", "--", "--emit=obj"], cwd=CRATE, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=tmp))
        deps = Path(tmp) / "release/deps"
        obj, = sorted(deps.glob("recon-*.o"))
        lib, = sorted(deps.glob("libside_margin_l1-*.rlib"))
        _, main, refs = section(obj.read_bytes(), "5recon4main")
        member, = [m for m in subprocess.check_output(["ar", "t", lib], text=True)
                   .splitlines() if m.endswith(".o")]
        name, body, rels = section(subprocess.check_output(["ar", "p", lib, member]),
                                   "14swapped_margin")
        off, = [o for o, k, a, sym in refs if ".text." + sym == name and (k, a) == (9, -4)]
        ins, = [i for i in md.disasm(main, 0) if i.disp_size and i.address+i.disp_offset == off]
        check(ins.mnemonic == "mov" and "rip" in ins.op_str, "anchor reference")
        check(len(body) == len(target) == 650 and len(rels) == 12, "library extent")
        fields = set()
        for o, k, a, _ in rels:
            check(k in (2, 4, 9) and a == -4, "relocation type")
            fields.update(range(o, o+4))
        diff = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
        check(sha(body) == SWAP_SOURCE and registered["id"] == "node115-risk-side-margin-swap-4483920",
              "library identity")
        check(len(fields) == 48 and set(diff) <= fields and diff == SWAP_DIFF,
              "raw comparison")
        print("recon GOTPCREL field", off, "swap 650B raw differences", len(diff), diff,
              "outside 48 relocation bytes", len(set(diff)-fields))


def decode(start, data):
    code = {i.address: i for i in md.disasm(data, start)}
    check(sum(i.size for i in code.values()) == len(data), "incomplete decode")
    return code


def reachable(code, start, stop=None):
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen or pc == stop:
            continue
        i = code[pc]
        seen.add(pc)
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM, "indirect jump")
            todo.append(i.operands[0].imm)
        if pc == 0x2ed62d3:  # terminal _Unwind_Resume@plt
            check(i.mnemonic == "call" and i.operands[0].imm == 0x63f0a50, "unwind")
            continue
        if i.mnemonic not in ("ret", "ud2", "jmp", "int3"):
            todo.append(pc+i.size)
    return seen


def expect(code, pc, *steps):
    for step in steps:
        i = code[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        check(actual == step, f"{pc:x} {actual} expected {step}")
        pc += i.size
    return pc


def rip(i):
    op, = [x for x in i.operands if x.type == cs.CS_OP_MEM]
    check(i.reg_name(op.mem.base) == "rip", "non-RIP")
    return i.address + i.size + op.mem.disp


def binding(code, raw, verbose=True):
    slots = {a: v for a, k, v in struct.iter_unpack("<QQq", raw) if k == 8}
    for pc, target in [(0x2ed5c59, STATE), (0x2ed5ce8, SWAP), (0x2ed5e46, NET)]:
        i = code[pc]
        slot = rip(i)
        check(slots.get(slot) == target, f"wrong relative binding at {pc:x}")
        if verbose:
            print(f"{pc:x} {i.bytes.hex()} slot {slot:x} RELATIVE -> {target:x}")
    return slots


def controls(code, raw):
    bad = bytearray(raw)
    field, = [n*24+16 for n, (a, k, _) in enumerate(struct.iter_unpack("<QQq", raw))
              if k == 8 and a == rip(code[0x2ed5ce8])]
    bad[field] ^= 1
    try:
        binding(code, bad, False)
    except ValueError as err:
        check(str(err) == "wrong relative binding at 2ed5ce8", "unexpected control")
        print("corrupt .rela.dyn addend bit 0 rejected:", err)
        return
    raise ValueError("accepted corrupt relative addend")


def pair_flow(code, slots):
    # Symbolic values for non-overlapping typed stack cells, relative to post-prologue RSP.
    stack = {(8, 8): "full asset", (16, 16): "key head", (32, 4): "key tail",
             (0xe0, 8): "state+16", (0x118, 8): "arg5", (0x120, 8): "arg6"}
    regs = {"r15": "context", "rsp": 0}
    calls = []

    def reg(op):
        name = i.reg_name(op.reg)
        return {"eax": "rax", "ecx": "rcx", "esi": "rsi"}.get(name, name)

    def addr(op):
        check(not op.mem.index, "indexed operand")
        base = i.reg_name(op.mem.base)
        if base == "rip":
            return rip(i)
        if base == "r15":
            return ("context", op.mem.disp)
        return regs[base] + op.mem.disp

    def get(op):
        if op.type == cs.CS_OP_REG:
            return regs[reg(op)]
        if op.type == cs.CS_OP_IMM:
            return op.imm
        if i.reg_name(op.mem.base) == "rip":
            return slots[addr(op)]
        return stack[addr(op), op.size]

    pc = 0x2ed5cca
    while pc < 0x2ed5dad:
        i = code[pc]
        dst, *src = i.operands
        if i.mnemonic == "call":
            fn = get(dst)
            if fn == SWAP:
                p = regs["rsi"]
                check((regs["rdi"], stack[p, 16], stack[p+16, 4], regs["rdx"]) ==
                      (("context", 168), "key head", "key tail", "full asset"), "swap args")
                side = regs["rcx"]
            else:
                check(fn == SIZE and stack[regs["rdi"]+40, 8] == 0x118, "size context")
                side = regs["rsi"]
            calls.append((fn, side))
            print(f"{pc:x} {i.bytes.hex()} -> {fn:x} side={side}")
            for r in ("rax", "rcx", "rdx", "rdi", "rsi", "xmm0"):
                regs.pop(r, None)
            regs["rax"], regs["rdx"] = (fn, side), "size second"
        else:
            op, = src
            if i.mnemonic == "lea":
                value = addr(op)
            elif i.mnemonic == "xor" and dst.reg == op.reg:
                value = 0
            else:
                check(i.mnemonic in ("mov", "movaps", "movapd"), "unexpected transfer")
                value = get(op)
            if dst.type == cs.CS_OP_REG:
                regs[reg(dst)] = value
            else:
                start = addr(dst)
                for key in list(stack):
                    pos, size = key
                    if pos < start + dst.size and start < pos + size:
                        del stack[key]
                stack[start, dst.size] = value
        pc += i.size
    check(calls == [(SWAP, 0), (SWAP, 1), (SIZE, 0), (SIZE, 1)], "call order")
    check([stack[p, 8] for p in (0x88, 0x118, 0x120, 0x128, 0x130)] ==
          ["state+16", "arg5", "arg6", (SWAP, 0), (SWAP, 1)] and
          regs["rbp"] == 0x118, "pair binding")
    print("context+168, selected 16+4 key, full asset -> stack +296/+304")


def verify_flow(c, slots):
    live = reachable(c, CALLER)
    chain = [0x2ed5b41, 0x2ed5bf9, 0x2ed5c4b, 0x2ed5c59, 0x2ed5c87, 0x2ed5cca,
             0x2ed5cf9, 0x2ed5d24, 0x2ed5dad, 0x2ed5db6, 0x2ed5e13, 0x2ed5e46,
             0x2ed5e89, 0x2ed5e8e]
    check(set(chain) <= live, "unreachable")
    for a, b in zip(chain, chain[1:]):
        check(b not in reachable(c, CALLER, a), f"dominance {a:x}")
    # The merge after the vector comparison has two possible 20-byte sources.
    expect(c, 0x2ed5bcc, "mov eax, dword ptr [r14 + 0x10]",
           "mov dword ptr [rsp + 0x20], eax", "movups xmm0, xmmword ptr [r14]",
           "jmp 0x2ed5bf9")
    check(rip(c[0x2ed5be8]) == rip(c[0x2ed5bf2]) + 16, "alternate key tail")
    expect(c, 0x2ed5bee, "mov dword ptr [rsp + 0x20], eax")
    expect(c, 0x2ed5bf9, "movaps xmmword ptr [rsp + 0x10], xmm0")
    expect(c, 0x2ed5c73, "imul rax, rdx, 0x2710", "sub r12, rax",
           "mov rsi, qword ptr [r15 + 0x158]", "cmp r12, rsi")
    expect(c, 0x2ed5cb1, "mov rax, qword ptr [r15 + 0x150]",
           "lea rcx, [r12 + r12*2]", "shl rcx, 5", "mov rax, qword ptr [rax + rcx + 0x20]")
    check(0x2ed5e89 not in reachable(c, 0x2ed5db8), "nonzero bypass")
    expect(c, 0x2ed5b41, "mov r14, rcx", "mov r12, rdx", "mov r15, rsi", "mov rbx, rdi",
           "mov qword ptr [rsp + 8], rdx", "mov qword ptr [rsp + 0x118], r8",
           "mov qword ptr [rsp + 0x120], r9")
    expect(c, 0x2ed5c4b, "lea rdi, [rsp + 0xd0]", "mov rdx, r12", "mov rcx, r15")
    expect(c, 0x2ed5c87, "jae 0x2ed628d", "mov r14d, dword ptr [rsp + 0xd0]")
    pair_flow(c, slots)
    expect(c, 0x2ed5dad, "cmp qword ptr [rsp + 0x88], 0", "je 0x2ed5e13")
    expect(c, 0x2ed5e13, "xor eax, eax", "test r14d, r14d", "setne al",
           "movzx ecx, byte ptr [r15 + 0x509]", "mov edx, dword ptr [rsp + 0x20]",
           "mov dword ptr [rsp + 0x40], edx", "movapd xmm0, xmmword ptr [rsp + 0x10]",
           "movapd xmmword ptr [rsp + 0x30], xmm0", "lea edx, [rax + rax*2 + 1]",
           "movzx ecx, cl", "lea rsi, [rsp + 0x30]", "mov rdi, r15")
    expect(c, 0x2ed5e4c, "xor ecx, ecx", "test rax, rax", "cmovg rcx, rax",
           "mov qword ptr [rsp + 0xc8], rcx", "lea rax, [rsp + 0xc8]",
           "mov qword ptr [rsp + 0x30], rax", "mov qword ptr [rsp + 0x38], rbp",
           "lea rax, [rsp + 0x128]", "mov qword ptr [rsp + 0x40], rax",
           "lea rdi, [rsp + 0x90]", "lea rsi, [rsp + 0x30]", "call 0x2f018d0",
           "movsd xmm6, qword ptr [rsp + 0x90]", "movsd xmm5, qword ptr [rsp + 0x98]")
    expect(c, 0x2ed61c5, "movsd qword ptr [rbx + 0x38], xmm6",
           "movsd qword ptr [rbx + 0x40], xmm5")
    # Account for call clobbers on the optional copy path.
    check(0x2ed61c5 in reachable(c, 0x2ed5ea0), "output reachable")
    after = {pc for pc in reachable(c, 0x2ed5ea0, 0x2ed61c5)
             if 0x2ed61c5 in reachable(c, pc)}
    writes = sorted(p for p in after if any(c[p].reg_name(r) in ("xmm5", "xmm6", "rbx")
                                             for r in c[p].regs_access()[1]))
    check(writes == [0x2ed5fdb, 0x2ed5fe4], f"unexpected writes {writes}")
    expect(c, 0x2ed5f72, "movsd qword ptr [rsp + 0xa0], xmm6",
           "movsd qword ptr [rsp + 0xa8], xmm5")
    expect(c, 0x2ed5fdb, "movsd xmm5, qword ptr [rsp + 0xa8]",
           "movsd xmm6, qword ptr [rsp + 0xa0]")
    for pc in after:
        if c[pc].mnemonic == "call":
            check(pc not in reachable(c, 0x2ed5ea0, 0x2ed5f72) and
                  0x2ed61c5 not in reachable(c, pc, 0x2ed5fdb), "spill path")
    for p in (0x2ed5b4d, 0x2ed5c7a, 0x2ed5cca, 0x2ed5ce3, 0x2ed5d12,
              0x2ed5d26, 0x2ed5d2e, 0x2ed5d36, 0x2ed5dad, 0x2ed5db6,
              0x2ed5e6f, 0x2ed5e89, 0x2ed61c5, 0x2ed61ca):
        print(f"{p:x} {c[p].bytes.hex()} {c[p].mnemonic} {c[p].op_str}")
    print("CFG (calls fall through except unwind)", len(live), "reachable;", len(chain)-1, "dominance checks")
    print("state+16 == 0 -> NET modes 1/4 -> signed positive part, &arg5, &pair -> excess -> out+56/+64")


def main():
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(blob) == SHA, "target digest")
    print("node115", SHA, "capstone", cs.__version__)
    elf = ELFFile(io.BytesIO(blob))
    text = elf.get_section_by_name(".text")
    delta = text["sh_offset"] - text["sh_addr"]
    raw = elf.get_section_by_name(".rela.dyn").data()
    ends = {CALLER: 0x2ed62d8, SWAP: 0x4483baa, STATE: 0x420536a,
            NET: 0x4479585, SIZE: 0x2ef404d, EXCESS: 0x2f01a6f}
    fdes = [r for r in eh_frame_records(blob)[1] if r["start"] in ends]
    check(len(fdes) == len(ends) and {r["start"]: r["end"] for r in fdes} == ends, "FDEs")
    catalog = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
    windows = {r["start"]: r for r in catalog["windows"] if r["start"] in ends}
    check(not any(r["start"] < ends[CALLER] and r["end"] > CALLER
                  for r in catalog["windows"] + catalog["extent_mismatches"]), "caller overlap")
    code = {}
    for start, end in ends.items():
        body = blob[start+delta:end+delta]
        code[start] = decode(start, body)
        print(f"FDE {start:x}..{end:x}", len(body), "bytes", len(code[start]), "insns", sha(body))
        if start != CALLER:
            w = windows[start]
            check(w["end"] == end and sha(body) == w["target_body_sha256"], "peer hash")
            check(w["target"] == "node115" and w["bytes"] == len(body), "peer identity")
            unequal = len(body) - w["raw_equal_bytes"]
            check(unequal == RAW_UNEQUAL[start], "registered raw comparison")
            print(w["id"], "registered raw unequal", unequal)
    c = code[CALLER]
    slots = binding(c, raw)
    controls(c, raw)
    verify_flow(c, slots)
    expect(code[SWAP], 0x448392e, "mov ebx, ecx")
    expect(code[SWAP], 0x44839de, "mov r15d, dword ptr [r13 + 0x30]", "movzx eax, bl",
           "mov rax, qword ptr [r13 + rax*8 + 8]")
    x = code[EXCESS]
    expect(x, 0x2f0190b, "mov r12, qword ptr [rsi + 0x10]")
    expect(x, 0x2f0191d, "mov r15, qword ptr [r12]")
    expect(x, 0x2f0193d, "mov rdx, qword ptr [r12 + 8]")
    expect(x, 0x2f0195d, "punpcklqdq xmm1, xmm0", "movq xmm0, r15",
           "movq xmm2, rdx", "punpcklqdq xmm0, xmm2", "psubq xmm1, xmm0")
    scale = rip(x[0x2f01996])
    ro = elf.get_section_by_name(".rodata")
    check(struct.unpack_from("<dd", blob, scale+ro["sh_offset"]-ro["sh_addr"]) ==
          (1e6, 1e6), "scale")
    expect(x, 0x2f019b6, "pand xmm1, xmm0", "movdqu xmmword ptr [rdi], xmm1")
    print(f"limits from bounds +8/+16, packed subtract, scale {scale:x} = 1e6/1e6")
    build(blob[SWAP+delta:ends[SWAP]+delta], windows[SWAP])
    print("PASS")


if __name__ == "__main__":
    main()
