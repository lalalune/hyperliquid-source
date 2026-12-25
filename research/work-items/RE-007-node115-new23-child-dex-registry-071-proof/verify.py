# SPDX-License-Identifier: MIT
"""Replay from repository root. No target execution or byte rewriting."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
target = Path("artifacts/node/115/hl-node")
assert sha(target.read_bytes()) == digest
print("node115", digest, "capstone", cs.__version__)
node = ELFFile(target.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rows = {int(r["start_va"], 16): r for r in csv.DictReader(
    open("work/index/node-115-fde.tsv"), delimiter="\t")}


def read(elf, va, n):
    off, = elf.address_offsets(va, n)
    elf.stream.seek(off)
    return elf.stream.read(n)


def body(a, n):
    r = rows[a]
    f = int(r["fde_va"], 16)
    size, back, disp, length = struct.unpack("<IIiI", read(node, f, 16))
    assert size >= 12 and f + 4 - back == int(r["cie_va"], 16)
    assert f + 8 + disp == a and length == n == int(r["size"])
    assert int(r["end_va"], 16) == a + n and r["section"] == ".text"
    return read(node, a, n)


def decode(b, a):
    ins = list(md.disasm(b, a))
    assert ins[-1].address + ins[-1].size == a + len(b)
    return ins


def calls(ins):
    return [(x.address, x.operands[0].imm) for x in ins
            if x.mnemonic == "call" and x.operands[0].type == cs.CS_OP_IMM]


def records(name):
    d = Path("research/work-items/RE-002-node115-" + name)
    j = json.loads((d / "linked-comparison.json").read_text())
    assert j["target_sha256"] == digest
    linked = (d / "linked-code.bin").read_bytes()
    assert sha(linked) == j["linked_sha256"]
    return j["fixed_bindings"], {int(r["id"].split("-")[-1], 16): r
                                 for r in j["records"]}, linked


fixed, reserves, rb = records("sort-reverse-link")
_, iters, ib = records("wave20-mono-link")
relative = {a: v for a, t, v in struct.iter_unpack(
    "<QQq", node.get_section_by_name(".rela.dyn").data()) if t == 8}
plt = node.get_section_by_name(".rela.plt")
dyn = node.get_section(plt["sh_link"])
slot, = [r["r_offset"] for r in plt.iter_relocations()
         if dyn.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
stub = fixed["_Unwind_Resume"]
assert read(node, stub, 2) == b"\xff\x25"
assert stub + 6 + struct.unpack("<i", read(node, stub + 2, 4))[0] == slot


def peer(a):
    direct = calls(decode(body(a, 813), a))
    (_, it), (_, again), (_, reserve), (_, resume) = direct
    assert it == again and resume == stub
    for addr, table, blob, kind, n in [
            (it, iters, ib, "btree..map..Iter", 551),
            (reserve, reserves, rb, "reserve21do_reserve_and_handle", 142)]:
        r = table[addr]
        assert kind in r["source_symbol"] and r["length"] == n
        b = blob[r["offset"]:r["offset"] + n]
        assert sha(b) == r["sha256"] and b == body(addr, n)
        print("peer", hex(a), kind, hex(addr), n, sha(b))
    return it, reserve


pairs = {0x22b2450: peer(0x22b2120), 0x5ac9df0: peer(0x5aca0f0)}
build = Path("work/071build").resolve()
crate = "src/node115-dex-registry-l1map-keys/b/Cargo.toml"
flags = "-C save-temps -C symbol-mangling-version=v0 -A warnings"
version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
assert "host: x86_64-unknown-linux-gnu" in version and "59807616e" in version
print(version.splitlines()[0])
subprocess.run(["cargo", "+1.95.0", "build", "-q", "-j2", "--release",
                "--locked", "--offline", "--manifest-path", crate],
               env=dict(os.environ, RUSTFLAGS=flags, CARGO_TARGET_DIR=str(build)), check=True)


def objects():
    for path in (build / "release/deps").glob("recon-*dex_registry_keys*.rcgu.o.rcgu.o"):
        elf = ELFFile(path.open("rb"))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_size"] == 757 and "Value176" in s.name and "from_iter" in s.name:
                sec = elf.get_section(s["st_shndx"])
                assert s["st_value"] == 0 and sec.data_size == 757
                rel = elf.get_section_by_name(".rela" + sec.name)
                syms = elf.get_section(rel["sh_link"])
                yield s.name, sec.data(), [(r["r_offset"], r["r_info_type"], r["r_addend"],
                                           syms.get_symbol(r["r_info_sym"]).name)
                                          for r in rel.iter_relocations()]


(name, raw, fields), = objects()
exe = ELFFile((build / "release/recon").open("rb"))
symbols = {s.name: s for s in exe.get_section_by_name(".symtab").iter_symbols()}
wrapper, = [s for k, s in symbols.items() if k.endswith("dex_registry_keys4keys4keys")]
w = wrapper["st_value"]
assert [v for _, v in calls(decode(read(exe, w, wrapper["st_size"]), w))] == [symbols[name]["st_value"]]
print("child keys ->", name)
print("object", raw.hex())
assert len(fields) == 8
for off, typ, add, sym in fields:
    assert add == -4 and raw[off:off+4] == bytes(4)
    print("RELA", hex(off), {4: "PLT32", 9: "GOTPCREL"}[typ], add, sym)
    if typ == 9:
        print("  RELATIVE", hex(fixed[sym]), "->", hex(relative[fixed[sym]]))


def compare(a, bindings, relas, verbose=False):
    # Compare scalar ELF expressions directly. Never edit either code buffer.
    target_body = body(a, len(raw))
    covered = set()
    errors = []
    for off, typ, add, sym in relas:
        if "Iterator4next" in sym and "Value176" in sym:
            dest = bindings[0]
        elif "reserve21do_reserve_and_handle" in sym:
            dest = bindings[1]
        else:
            dest = fixed[sym]
        assert typ == (4 if sym not in fixed or sym == "_Unwind_Resume" else 9)
        expected = struct.pack("<i", dest + add - (a + off))
        observed = target_body[off:off+4]
        covered.update(range(off, off+4))
        errors.extend(off+i for i in range(4) if expected[i] != observed[i])
        if verbose:
            print(hex(a+off), "S/G/L", hex(dest), "expected", expected.hex(), "actual", observed.hex())
    diff = [i for i, (x, y) in enumerate(zip(raw, target_body)) if x != y]
    assert len(covered) == 32 and set(diff) <= covered
    if verbose:
        print(hex(a), "raw differences", len(diff), "predicted differences", len(errors))
    return errors


for a, pair in pairs.items():
    assert not compare(a, pair, fields, True)
    other, = [v for k, v in pairs.items() if k != a]
    wrong = compare(a, other, fields)
    assert wrong
    print("swapped peer rejected", len(wrong), "bytes")
    off, typ, add, sym = fields[0]
    bad = [(off, typ, add+1, sym)] + fields[1:]
    assert compare(a, pair, bad)[0] == off
    print("corrupt RELA addend rejected at", hex(off))


def reachable(ins):
    index = {x.address: x for x in ins}
    seen = set()
    todo = [ins[0].address]
    while todo:
        pc = todo.pop()
        if pc in seen or pc == ins[-1].address + ins[-1].size:
            continue
        x = index[pc]
        seen.add(pc)
        if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == cs.CS_OP_IMM:
            todo.append(x.operands[0].imm)
        if x.mnemonic not in ("ret", "jmp", "ud2", "int3"):
            todo.append(pc + x.size)
    return seen


def check_loop(ins, dest, consumer):
    reachable_set = reachable(ins)
    site, = [pc for pc, v in calls(ins) if v == dest]
    i = next(i for i, x in enumerate(ins) if x.address == site)
    loop = ins[i-2:i+32]
    assert all(x.address in reachable_set for x in loop)
    expected = f"""lea rdi, [rsp + 0xf0]
lea rsi, [rsp + 0x38]
call {dest:#x}
mov rax, qword ptr [rsp + 0xf0]
mov qword ptr [rsp + 0x28], rax
mov r12, qword ptr [rsp + 0xf8]
mov rbp, qword ptr [rsp + 0x100]
test rbp, rbp
je {loop[25].address:#x}
shl rbp, 3
xor r15d, r15d
lea r13, [rsp + 0x80]
nop word ptr [rax + rax]
mov rdx, qword ptr [r12 + r15]
mov qword ptr [rsp + 0x80], 0
mov dword ptr [rsp + 8], 3
mov dword ptr [rsp], 2
mov rdi, r14
mov rsi, rbx
xor ecx, ecx
mov r9, r13
call {consumer:#x}
add r15, 8
cmp rbp, r15
jne {loop[13].address:#x}
mov rsi, qword ptr [rsp + 0x28]
test rsi, rsi
je {loop[32].address:#x}
shl rsi, 3
mov rdi, r12
xor edx, edx
call qword ptr [rip + {fixed['_rjem_sdallocx']-loop[32].address:#x}]
add r14, 0x670
mov rdi, r14"""
    assert [x.mnemonic+" "+x.op_str for x in loop] == expected.splitlines()
    return loop


for a, dest, consumer in [(0x2a88c90, 0x22b2450, 0x2a84990),
                          (0x55890d0, 0x5ac9df0, 0x55817e0),
                          (0x5589510, 0x5ac9df0, 0x5581cb0)]:
    b = body(a, 1087)
    ins = decode(b, a)
    loc, = [x for x in ins if x.mnemonic == "lea" and x.op_str.startswith("r8, [rip")]
    record = loc.address + loc.size + loc.operands[1].mem.disp
    n, line, col = struct.unpack("<QII", read(node, record+8, 16))
    assert (n, line, col) == (37, 11, 29)
    assert read(node, relative[record], n) == b"l1/src/dex_registry/clearinghouses.rs"
    body(consumer, 1226)
    loop = check_loop(ins, dest, consumer)
    print("caller", hex(a), "location", hex(record), "collect", hex(loop[2].address),
          "->", hex(dest), "key in rdx", hex(loop[21].address), "->", hex(consumer),
          "empty", hex(loop[25].address), "free", hex(loop[31].address))
    stride = loop[22]
    pos = stride.address - a + stride.imm_offset
    assert b[pos] == 8
    damaged = b[:pos] + bytes([4]) + b[pos+1:]
    try:
        check_loop(decode(damaged, a), dest, consumer)
    except AssertionError:
        print("corrupt key stride 8 -> 4 rejected", hex(a+pos))
    else:
        raise ValueError("stride corruption escaped")
