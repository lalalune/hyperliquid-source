"""Offline RE-002 receipt prefix comparison. Run from repository root."""
import csv
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print("RE-002 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = target.open("rb")
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def section(name):
    s = elf.get_section_by_name(name)
    return s["sh_addr"], s.data()


def read(region, va, size):
    base, data = region
    i = va - base
    assert 0 <= i <= len(data) - size
    return data[i:i + size]


code = section(".text")
ro = section(".rodata")
relro = section(".data.rel.ro")
eh = section(".eh_frame")
rela = {a: v for a, info, v in struct.iter_unpack("<QQq", section(".rela.dyn")[1]) if info == 8}
name = "reth-rpc-eth-types"
inventory = json.loads((packet.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((packet.parent / "RE-002-build-provenance/provenance-115.json").read_text())
files = ["src/fee_history.rs", "src/utils.rs"]
assert inventory["target"]["sha256"] == digest
assert [r["source_files"] for r in inventory["forks"] if r["directory"] == name] == [files]
prefix = f"z_forks/{name}/".encode()
offsets = [m.start() for m in re.finditer(prefix, ro[1])]
facts = [r["evidence"] for r in prov["facts"] if r["key"] == "crate.z_forks_dir" and r["value"] == name]
assert facts == [dict(file_offset=hex(elf.get_section_by_name(".rodata")["sh_offset"] + offsets[0]),
                      occurrences=len(offsets), section=".rodata")]
assert len(offsets) == 2
locations = {}
for file, i in zip(files, offsets):
    path = prefix + file.encode()
    assert ro[1][i:i+len(path)+1] == path + b"\0"
    for slot, value in rela.items():
        if value == ro[0] + i:
            length, line, col = struct.unpack("<QII", read(relro, slot + 8, 16))
            assert length == len(path)
            locations[slot] = (file, line, col)
assert locations == {0x642d118: (files[0], 34, 28), 0x64438e0: (files[0], 70, 43),
                     0x64438f8: (files[0], 68, 13), 0x640eb38: (files[1], 19, 13)}

starts = {0x171f7e0, 0x2355610, 0x2a1fd20, 0x294cfc0, 0x2a26d40, 0x1681da0, 0x16c1830}
ins = {}
with open("work/index/node-115-fde.tsv") as index:
    for row in csv.DictReader(index, delimiter="\t"):
        start = int(row["start_va"], 16)
        if start not in starts:
            continue
        fde = int(row["fde_va"], 16)
        length, back, delta, size = struct.unpack("<IIiI", read(eh, fde, 16))
        cie = fde + 4 - back
        header = read(eh, cie, 24)
        # zR or zPLR, final augmentation byte DW_EH_PE_pcrel | sdata4
        assert (header[8:17] == bytes.fromhex("017a5200017810011b") or
                (header[8:17] == bytes.fromhex("017a504c5200017810") and
                 header[17:19] == b"\x07\x9b" and read(eh, cie+24, 1) == b"\x1b"))
        assert length >= 12 and fde + 8 + delta == start and start + size == int(row["end_va"], 16)
        body = list(md.disasm(read(code, start, size), start))
        assert sum(x.size for x in body) == size
        ins.update((x.address, x) for x in body)
        print("FDE", hex(fde), hex(start), size)
assert starts <= ins.keys()


def rip(x):
    op = x.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return x.address + x.size + op.mem.disp


for addr in (0x235589d, 0x23558ac, 0x2a217c3, 0x2a217b1, 0x171fa94):
    assert ins[addr].mnemonic == "lea"
    slot = rip(ins[addr])
    print(hex(addr), "->", hex(slot), *locations[slot])
assert {rip(ins[a]) for a in (0x235589d, 0x23558ac, 0x2a217c3, 0x2a217b1, 0x171fa94)} == locations.keys()
for addr in (0x294d1dd, 0x2a27cf5, 0x171fa9b):
    slot = rip(ins[addr])
    assert ins[addr].mnemonic == "call"
    assert (slot, rela[slot]) == ((0x64df520, 0x1681da0) if addr == 0x171fa9b else (0x64e2248, 0x171f7e0))
    print("call", hex(addr), hex(slot), "->", hex(rela[slot]))
assert read(ro, rip(ins[0x1681da7]), 28) == b"attempt to add with overflow"


def asm(x):
    return x.mnemonic + " " + x.op_str


for addr, expected in {
    0x171f7f1: "mov rbp, r9", 0x171f7f4: "mov r13, r8", 0x171f7f7: "mov rbx, rcx",
    0x171f7fa: "mov r15, rdx", 0x171f812: "jne 0x171f920",
    0x171f931: "mov rcx, qword ptr [r15 + 0x40]", 0x171f938: "je 0x171f9a8",
    0x171f93d: "je 0x171f9a8", 0x171f94e: "dec rcx", 0x171f951: "add rdx, -0x28",
    0x171f935: "test rcx, rcx", 0x171f93a: "test rbp, rbp", 0x171f93f: "shl rbp, 3",
    0x171f943: "lea rdx, [rbp*4]", 0x171f94b: "add rdx, rbp",
    0x171f955: "xor esi, esi", 0x171f957: "xor eax, eax",
    0x171f982: "jmp 0x171f9ac", 0x171f9a8: "xor ecx, ecx", 0x171f9aa: "xor eax, eax",
    0x171f9fb: "mov qword ptr [rsp + 0xe0], rsi", 0x171fa03: "mov qword ptr [rsp + 0xe8], rax",
    0x171fa6a: "lea rsi, [rsp + 0x20]", 0x171fa7a: "call 0x16c1830",
    0x16c18fa: "mov r9, qword ptr [rsi + 0xc8]", 0x16c1990: "mov qword ptr [rsp + 0x60], r9",
}.items():
    assert asm(ins[addr]) == expected, (hex(addr), asm(ins[addr]))

compiler = ["rustc", "+1.95.0"]
print(subprocess.check_output(compiler + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    test = Path(tmp) / "tests"
    subprocess.run(compiler + ["--test", "-O", "-Coverflow-checks=yes", str(packet / "prefix.rs"),
                               "-o", str(test)], check=True)
    subprocess.run([test, "--test-threads=1"], check=True, stdout=subprocess.PIPE)
    print("independent Rust bounds_and_borrow and checked_logs passed")
    obj = Path(tmp) / "prefix.o"
    subprocess.run(compiler + ["--crate-type", "lib", "--emit", "obj", "-Copt-level=3",
                               "-Coverflow-checks=yes", "-Ctarget-cpu=x86-64-v3",
                               str(packet / "prefix.rs"), "-o", str(obj)], check=True)
    with obj.open("rb") as f:
        probe = ELFFile(f)
        raw = probe.get_section_by_name(".text.prefix").data()
        reloc = probe.get_section_by_name(".rela.text.prefix")
        symbols = probe.get_section(reloc["sh_link"])
        assert any(r["r_offset"] == 0x6a and "panic_const_add_overflow" in
                   symbols.get_symbol(r["r_info_sym"]).name for r in reloc.iter_relocations())
        print("probe .text.prefix", len(raw), hashlib.sha256(raw).hexdigest())

# Compare live register roles separately across the loop exit and the subtraction.
loop = dict(rdi="r13", r8="rsi", r9="rdi", rdx="rcx", rsi="rdx")
gas = dict(rcx="rdx", r8="rcx", edx="esi", rdx="rsi")
edges = {0x60: 0x171fa94, 0x49: 0x171f97d, 0x30: 0x171f960}


def compare(data, va, start, stop, mapping, show=False):
    a = list(md.disasm(data, va))
    b = list(md.disasm(raw[start:stop], start))
    assert sum(x.size for x in a) == len(data) and sum(x.size for x in b) == stop-start
    assert len(a) == len(b)
    for x, y in zip(a, b):
        if y.group(cs.CS_GRP_JUMP):
            expected = y.mnemonic + " " + hex(edges[y.operands[0].imm])
        elif y.address == 0x49:  # counter dies, prior cumulative value becomes live
            assert asm(y) == "mov r8, qword ptr [rdi + r9 - 0x10]"
            expected = "mov rcx, qword ptr [r13 + rdi - 0x10]"
        elif y.address == 0x52:
            expected = "mov rdx, qword ptr [rbx + 0x18]"
            assert asm(y) == "mov rcx, qword ptr [rcx + 0x18]"
        else:
            expected = re.sub(r"\b\w+\b", lambda m: mapping.get(m[0], m[0]), asm(y))
        if asm(x) != expected:
            raise ValueError(f"{x.address:#x} {asm(x)} expected {expected}")
        if show:
            print(hex(x.address), asm(x), "|", hex(y.address), asm(y))
    print("role match", len(a), "instructions, raw equal", data == raw[start:stop])


span = read(code, 0x171f960, 0x22)
tail = read(code, 0x171f9ac, 13)
compare(span, 0x171f960, 0x30, 0x4e, loop, True)
compare(tail, 0x171f9ac, 0x52, 0x5f, gas, True)
for data, va, start, stop, mapping, pos in [
    (span, 0x171f960, 0x30, 0x4e, loop, 4),   # log field
    (span, 0x171f960, 0x30, 0x4e, loop, 7),   # overflow destination
    (tail, 0x171f9ac, 0x52, 0x5f, gas, 11),  # unsigned condition
]:
    corrupt = bytearray(data)
    corrupt[pos] ^= 1
    try:
        compare(bytes(corrupt), va, start, stop, mapping)
    except ValueError as error:
        print("rejected", hex(va+pos), error)
    else:
        raise AssertionError("accepted mutation")
