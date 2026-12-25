"""Replay from repository root. Never load the target as executable code."""
import csv
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
stream = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
elf = ELFFile(stream)
print(digest, sys.version.split()[0], cs.__version__, elftools.__version__, flush=True)
parent, store = 0x2af7150, 0x2502370
index = {int(r["start_va"], 16): r for r in csv.DictReader(
    open("work/index/node-115-fde.tsv"), delimiter="\t")}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def read(name, addr, size):
    s = elf.get_section_by_name(name)
    off = addr - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    stream.seek(s["sh_offset"] + off)
    return stream.read(size)


def frame(start):
    row = index[start]
    pos = int(row["fde_va"], 16)
    prefix = read(".eh_frame", pos, 21)
    length, back, delta, size, aug, lsda = struct.unpack("<IIiIBi", prefix)
    assert pos + 8 + delta == start and start + size == int(row["end_va"], 16)
    cie = pos + 4 - back
    assert cie == int(row["cie_va"], 16) == 0x103d604 and aug == 4
    c = read(".eh_frame", cie, 32)
    assert c[8:19] == b"\x01zPLR\0\x01\x78\x10\x07\x9b" and c[23:25] == b"\x1b\x1b"
    assert cie + 19 + struct.unpack_from("<i", c, 19)[0] == 0x64efa28
    addr = pos + 17 + lsda
    assert addr == int(row["lsda_va"], 16)
    body = read(".text", start, size)
    ops = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in ops.values()) == size
    for i in ops.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ops
    raw = read(".gcc_except_table", addr, 68 if start == parent else 20)
    fde = read(".eh_frame", pos, length + 4)
    print(f"{start:#x} size={size} instructions={len(ops)} FDE@{pos:#x}={fde.hex()}")
    print(f"LSDA@{addr:#x}={raw.hex()}")
    return ops, raw, fde, body


def sites(raw, base, ops):
    # Both omit LPStart. The parent additionally has a type-table offset.
    assert raw[:2] in (b"\xff\xff", b"\xff\x9b")
    cursor = 2 if raw[1] == 255 else 3
    assert raw[cursor] == 1
    end = cursor + 2 + raw[cursor + 1]
    cursor += 2

    def uleb():
        nonlocal cursor
        n = 0
        for shift in range(0, 35, 7):
            assert cursor < end
            v = raw[cursor]
            cursor += 1
            n |= (v & 127) << shift
            if v < 128:
                return n
        raise ValueError("oversize call-site value")

    result = {}
    last = base
    while cursor < end:
        offset, length, pad, action = (uleb() for _ in range(4))
        lo = base + offset
        hi = lo + length
        assert last <= lo < hi and lo in ops
        assert hi in ops or hi == int(index[base]["end_va"], 16)
        last = hi
        landing = base + pad if pad else 0
        assert not pad or landing in ops
        for pc, ins in ops.items():
            if ins.mnemonic == "call" and lo <= pc + ins.size - 1 < hi:
                result[pc] = (landing, action, lo, hi)
    return result


def routes(praw, sraw):
    ps = sites(praw, parent, p)
    ss = sites(sraw, store, s)
    assert ps[0x2af76af] == (0x2af77cc, 0, 0x2af76a0, 0x2af76b4)
    assert ps[0x2af77b2][:2] == (0x2af77cc, 0)
    assert ps[0x2af7588][:2] == (0x2af77ce, 0)
    assert ps[0x2af76e6][:2] == (0, 0)
    assert ps[0x2af77db][:2] == (0x2af77e8, 1)
    assert ss[0x250241f] == (0x2502427, 0, 0x2502415, 0x2502425)
    for pc in (0x2502392, 0x25023ef, 0x2502401, 0x250243f):
        assert ss[pc][:2] == (0, 0)
    return ps | ss


def sequence(ops, addr, expected):
    for want in expected.split("|"):
        i = ops[addr]
        got = (i.mnemonic + " " + i.op_str).strip()
        assert got == want, (hex(addr), got, want)
        addr += i.size
    return addr


p, pr, _, _ = frame(parent)
s, sr, sf, sb = frame(store)
mapping = routes(pr, sr)
for pc in sorted(mapping):
    pad, action, lo, hi = mapping[pc]
    print(f"{pc:x} in [{lo:x},{hi:x}) -> {pad:x} action={action}")

sequence(p, 0x2af741d, "lea rdi, [rsp + 0x158]|lea rdx, [rsp + 0x80]|lea rcx, [rsp + 0x4b]|mov rsi, rbp|call 0x2af6580")
sequence(p, 0x2af7507, "mov r12, qword ptr [r15 + 0x38f0]|test r12, r12|je 0x2af7596|mov r13, qword ptr [r15 + 0x38e8]|lea r14, [r12 + r12*4]|mov rdi, r14")
sequence(p, 0x2af752b, "test rax, rax|je 0x2af77aa")
sequence(p, 0x2af77aa, "mov edi, 1|mov rsi, r14")
sequence(p, 0x2af7638, "add rsi, 0x45")
sequence(p, 0x2af7650, "mov r8d, dword ptr [rsi + rdi]|movzx r9d, byte ptr [rsi + rdi + 4]|mov byte ptr [rdx + 4], r9b|mov dword ptr [rdx], r8d|add rdx, 5|add rdi, 0x50|cmp rcx, rdi|jne 0x2af7650")
sequence(p, 0x2af766e, "mov rcx, qword ptr [r15 + 0x38f8]|mov qword ptr [rsp + 0x138], r12|mov qword ptr [rsp + 0x140], rax|mov qword ptr [rsp + 0x148], r12|mov qword ptr [rsp + 0x150], rcx|mov rdi, qword ptr [rbx + 0x2c8]|add rdi, 0x10|lea rdx, [rip + 0x3950ae9]|lea rsi, [rsp + 0x138]|call 0x2502370")
sequence(p, 0x2af76c3, "lea rsi, [rsp + 0x158]|mov edx, 0xb0")
sequence(p, 0x2af76e6, "call 0x2cedc50")
sequence(p, 0x2af77cc, "jmp 0x2af77d0|jmp 0x2af77d0|mov rbx, rax|lea rdi, [rsp + 0x158]|call 0x2abc3f0|mov rdi, rbx|call 0x63f0a50")
sequence(s, 0x2502386, "mov r13, qword ptr [rsi]|mov r14, qword ptr [rsi + 8]|mov edi, 0x30")
sequence(s, 0x2502398, "test rax, rax|je 0x2502415")
sequence(s, 0x2502415, "mov edi, 8|mov esi, 0x30")
sequence(s, 0x2502425, "ud2|mov rbx, rax|test r13, r13|je 0x2502445|lea rsi, [r13*4]|add rsi, r13|mov rdi, r14|xor edx, edx")
sequence(s, 0x2502445, "mov rdi, rbx|call 0x63f0a50")
sequence(s, 0x25023ef, "call 0x29dd5e0")

relative = {a: d for a, k, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
assert relative[0x64efa28] == 0x5cad7b0
for pc, target in [(0x2af7525, 0x6355830), (0x2af77b2, 0x141e264),
                   (0x2502392, 0x6355830), (0x2502401, 0x5a8baa0),
                   (0x250241f, 0x141e251), (0x250243f, 0x635de30),
                   (0x2af77e8, 0x1680cab)]:
    ins = (s | p)[pc]
    assert ins.mnemonic == "call" and ins.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = pc + ins.size + ins.disp
    assert relative[slot] == target and target in index
    print(f"{pc:x} via {slot:x} RELATIVE {target:x}")
plt = next(decoder.disasm(read(".plt", 0x63f0a50, 6), 0x63f0a50))
assert plt.mnemonic == "jmp" and plt.operands[0].mem.base == cs.x86.X86_REG_RIP
jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
         if r["r_offset"] == plt.address + plt.size + plt.disp]
assert jump["r_info_type"] == 7
assert elf.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
print("PLT _Unwind_Resume", hex(jump["r_offset"]))


def compare(label, a, b, fields):
    assert len(a) == len(b)
    diff = [k for k, (x, y) in enumerate(zip(a, b)) if x != y]
    print(label, "raw", len(a)-len(diff), "/", len(a), "diff", diff)
    assert all(any(off <= k < off + 4 for off in fields) for k in diff)


def rebuild(tmp):
    subprocess.run(["bash", here / "build.sh", tmp], check=True)
    for path in Path(tmp).glob("probe.probe.*.rcgu.o"):
        with path.open("rb") as f:
            obj = ELFFile(f)
            names = [sec.name for sec in obj.iter_sections()
                     if sec.name.startswith(".text.") and sec.name.endswith("5store")]
            if not names:
                continue
            name, = names
            table = ".gcc_except_table." + name[6:]
            sym = obj.get_section_by_name(".symtab")

            def relocs(section):
                for r in obj.get_section_by_name(".rela" + section).iter_relocations():
                    entry = sym.get_symbol(r["r_info_sym"])
                    label = entry.name or obj.get_section(entry["st_shndx"]).name
                    yield r["r_offset"], r["r_info_type"], label, r["r_addend"]

            body = obj.get_section_by_name(name).data()
            print("object store", body.hex())
            fields = list(relocs(name))
            print("RELA text", fields)
            assert [(o, k, a) for o, k, _, a in fields] == [
                (o, k, -4) for o, k in zip([36,128,147,177,209,217], [9,4,9,9,9,4])]
            assert all(token in r[2] for token, r in zip(
                ["_rjem_malloc", "5scope", "drop_slow", "handle_alloc_error",
                 "_rjem_sdallocx", "_Unwind_Resume"], fields))
            compare("text", body, sb, [r[0] for r in fields])
            refs = [r for r in relocs(".eh_frame") if r[2] in (name, table)]
            print("RELA eh_frame", refs)
            start = refs[0][0] - 8
            assert refs == [(start+8, 2, name, 0), (start+17, 2, table, 0)]
            eh = obj.get_section_by_name(".eh_frame").data()
            end = start + 4 + struct.unpack_from("<I", eh, start)[0]
            cie = start + 4 - struct.unpack_from("<I", eh, start+4)[0]
            personality, = [r for r in relocs(".eh_frame") if r[0] == cie+19]
            assert personality[1:] == (2, "DW.ref.rust_eh_personality", 0)
            print("object CIE", eh[cie:cie+32].hex(), "RELA", personality)
            compare("shared CIE", eh[cie:cie+32], read(".eh_frame", 0x103d604, 32), [19])
            print("object FDE", eh[start:end].hex())
            compare("FDE", eh[start:end], sf, [4, 8, 17])
            data = obj.get_section_by_name(table).data()
            assert obj.get_section_by_name(".rela" + table) is None
            print("object LSDA", data.hex())
            compare("LSDA", data, sr, [])
            return
    raise AssertionError("store section missing")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    sys.stdout.flush()
    rebuild(tmp)


def reject(label, a, b):
    try:
        routes(a, b)
    except AssertionError:
        print("rejected", label)
        return
    raise AssertionError("accepted " + label)


# Change decoded inputs only, after authentication. Both substitute landing
# pads are valid instruction boundaries. Neither is the original cleanup.
bad = bytearray(pr)
pos = bad.index(bytes.fromhex("d00a14fc0c00"))
bad[pos+3] = 0xea  # 0x2af77ba, the other destructor
assert sites(bad, parent, p)[0x2af76af][0] == 0x2af77ba
reject("publication -> unrelated cleanup", bad, sr)
bad = bytearray(sr)
pos = bad.index(bytes.fromhex("b70100"))
bad[pos] = 0xd5  # 0x2502445, skip the release
assert sites(bad, store, s)[0x250241f][0] == 0x2502445
reject("allocation dispatch -> resume block", pr, bad)
bad = bytearray(pr)
bad[bad.index(bytes.fromhex("d00a14fc0c00"))+2] -= 1
reject("call-site interval ends inside call", bad, sr)
print("PASS")
