"""Offline #115 rank row lifetime checks. Run from repository root."""
import csv
import hashlib
import json
from pathlib import Path
from struct import unpack_from

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")
root = Path("research/work-items")
target = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
blob = target.read_bytes()
digest = sha(blob)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
child = Path("src/node115-risk-rank-scan/rows")
assert sha((child/"lib.rs").read_bytes()) == "fcf756dbd21001815e0e432e71b030790c75ddac5368538b6e086f2b1ddb15bb"
assert sha((child/"Cargo.toml").read_bytes()) == "09cfe392eb8fdcca0aa119eabfda4c15ee6258bff2b6f78ec770b4fbbcdfbdfc"
slots = {0x64e8cb0, 0x64df4a0, 0x64df508, 0x647a740, 0x64df520, 0x64df4c0}
rel = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    assert elf['e_machine'] == 'EM_X86_64'
    segments = [(s['p_vaddr'], s['p_offset'], s['p_filesz'])
                for s in elf.iter_segments(type="PT_LOAD")]
    section = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(section["sh_link"])
    for r in section.iter_relocations():
        a = r['r_offset']
        if a in slots:
            assert a not in rel
            if r['r_info_type'] == 8:
                rel[a] = r['r_addend']
            else:
                assert r['r_info_type'] == 6
                rel[a] = symbols.get_symbol(r['r_info_sym']).name
assert set(rel) == slots and rel[0x64df508] == 'memcpy'
assert rel[0x64df4a0] == 0x635de30 and rel[0x64e8cb0] == 0x43bbe90


def read(a, n):
    off, = [o+a-v for v, o, size in segments if v <= a and a+n <= v+size]
    return blob[off:off+n]


M, E, B, F = 0x3c6dc40, 0x3d9e0b0, 0x3ebe180, 0x3914de0
C, D, G, P = 0x35c3520, 0x4591d90, rel[0x64e8cb0], 0x3d9d170
sizes = {M:389, E:729, B:618, F:431, C:237, D:157, G:100, P:769}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code, lsda = {}, {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 0)
        if a not in sizes:
            continue
        p = int(row["fde_va"], 0)
        length, back, delta, size, aug = unpack_from("<IIiIB", read(p, 17))
        cie = p+4-back
        assert cie == int(row["cie_va"], 0) and length >= 13+aug
        assert p+8+delta == a and size == sizes[a] == int(row["end_va"], 0)-a
        if aug:
            assert aug == 4 and read(cie+8, 6) == b'\x01zPLR\0'
            assert read(cie+23, 2) == b'\x1b\x1b'
            lsda[a] = p+17+unpack_from("<i", read(p+17, 4))[0]
            assert lsda[a] == int(row["lsda_va"], 0)
        else:
            assert read(cie+8, 4) == b'\x01zR\0' and read(cie+16, 1) == b'\x1b'
        ins = list(md.disasm(read(a, size), a))
        assert sum(i.size for i in ins) == size
        starts = {i.address for i in ins}
        for i in ins:
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].imm in starts
            code[i.address] = i
        print(f"FDE {p:x} {a:x}+{size} LSDA {lsda.get(a,0):x}")
assert len(code) and all(a in code for a in sizes)


def ref(a):
    i = code[a]
    for op in i.operands:
        if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
            return a+i.size+op.mem.disp
    assert i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


def seq(a, *expected):
    for s in expected:
        i = code[a]
        assert i.mnemonic+" "+i.op_str == s, (hex(a), i.mnemonic, i.op_str, s)
        a += i.size
    return a


def compare(packet, filename, a):
    folder = root / packet
    r, = [r for r in json.loads((folder / filename).read_text())['records'] if r['start'] == a]
    k = r['source_offset']
    src = (folder / 'bodies.bin').read_bytes()[k:k+sizes[a]]
    assert sha(src) == r['source_body_sha256']
    diff = {j for j,(x,y) in enumerate(zip(src, read(a, sizes[a]))) if x != y}
    mask = set()
    for field in r['relocations']:
        j = field['offset']
        assert field['width'] == 4 and field['addend'] == -4
        mask.update(range(j,j+4))
        i, = [i for i in code.values() if i.address < a+j and i.address+i.size == a+j+4]
        dest = ref(i.address)
        if 'resolved' in field:
            assert dest == int(field['resolved'], 0)
        print(f"  field +{j} kind={field['kind']} {src[j:j+4].hex()}->{read(a+j,4).hex()} ref={dest:x}")
    assert diff <= mask
    print(f"{a:x} raw-diff={len(diff)}/{len(src)} masked={len(mask)} outside=0")
    return r


scan = "RE-007-node115-risk-rank-scan"
fold = compare(scan, "records.json", F)
assert fold["relocations"][1]["symbol"].endswith("_4rows")
print("fold growth", fold["relocations"][1]["symbol"])
assert "8grow_one" in fold["relocations"][1]["symbol"]
drop = compare("RE-002-node115-rayon-bridge-jobs", "census.json", D)
print("drop rebuild reference", drop['refers'])
for at, dest in [(0x3c6dc80,E), (0x3d9e145,B), (0x3ebe1f9,F), (0x3ebe220,C),
                 (0x3914ebf,0x446b840), (0x3914f1c,0x64e8cb0),
                 (0x3d9e274,0x64df508), (0x3d9e2bb,0x43bd910), (0x3d9e32e,0x43bd910),
                 (0x35c35fa,D), (0x3d9e367,D), (0x3d9e376,D),
                 (0x3d9d44f,0x45923e0), (0x3d9d45e,0x45923e0)]:
    assert code[at].mnemonic == "call" and ref(at) == dest
    print(f"call {at:x}->{dest:x}")
for at in [0x3914f81,0x35c35f1,0x3d9e35e,0x3c6ddb7,0x4591daf,0x3d9e1dd]:
    assert ref(at) == 0x64df4a0
for at in [0x3914f8a,0x35c3602,0x3d9e37e,0x3c6ddc0]:
    assert ref(at) == 0x63f0a50
assert ref(0x3d9e188) == 0x647a740 and ref(0x3d9e18f) == 0x64df520
n, line, col = unpack_from("<QII", read(0x647a748, 16))
path = read(rel[0x647a740], n).decode()
assert path.endswith('/iter/traits/accum.rs') and (line,col) == (204,1)
print("sum location", path, line, col)
print("relative", ' '.join(f'{k:x}->{v:x}' for k,v in sorted(rel.items()) if isinstance(v,int)))


def decode(a, data):
    """Decode the two LSDA header forms used here, then ULEB call sites."""
    pos = 0

    def byte():
        nonlocal pos
        pos += 1
        return data[pos-1]

    def uleb():
        val = 0
        for shift in range(0, 64, 7):
            b = byte()
            val |= (b & 127) << shift
            if b < 128:
                return val
        raise ValueError("oversized ULEB")
    assert byte() == 255
    t = byte()
    if t == 0x9b:
        uleb()
    else:
        assert t == 255
    assert byte() == 1
    n = uleb()
    end = pos+n
    entries = []
    while pos < end:
        lo = a+uleb()
        hi = lo+uleb()
        pad, action = uleb(), uleb()
        assert lo in code and (hi in code or hi == a+sizes[a])
        assert a <= lo < hi <= a+sizes[a]
        assert not entries or entries[-1][1] <= lo
        assert not pad or (pad < sizes[a] and a+pad in code)
        entries.append((lo, hi, a+pad if pad else 0, action))
    assert pos == end
    return entries


def route(entries, call, expected, action=0):
    i = code[call]
    assert i.mnemonic == 'call'
    lo, hi, pad, act = next(e for e in entries if e[0] <= call and call+i.size <= e[1])
    if (pad, act) != (expected, action):
        raise ValueError(f"wrong pad/action for {call:x}: {pad:x}/{act}")
    print(f"{call:x} in [{lo:x},{hi:x}) -> {pad:x}/{act}")


tables = {a: decode(a, read(lsda[a], 56)) for a in (M,E,C,F,P)}
for a, call, pad in [
        (M,0x3c6dc80,0x3c6dd9c), (F,0x3914ebf,0x3914f70),
        (F,0x3914f1c,0x3914f5c), (C,0x35c35d8,0x35c35e0),
        (E,0x3d9e145,0), (E,0x3d9e18f,0x3d9e36e),
        (E,0x3d9e32e,0x3d9e36e), (E,0x3d9e2bb,0x3d9e338),
        (P,0x3d9d396,P+0x2ac),
        (P,0x3d9d412,P+0x2e6)]:
    route(tables[a], call, pad)
for call in (0x3d9e367,0x3d9e376):
    route(tables[E], call, 0x3d9e383, 1)
assert ref(0x3d9e383) == 0x64df4c0

# Check the ownership-bearing instructions on the paths selected above.
seq(0x3914f17, "lea rdi, [rsp + 0x10]")
seq(0x3914f5c, "mov r14, rax", "mov rbp, qword ptr [rsp + 0x10]",
    "test rbp, rbp", "je 0x3914f87", "mov rbx, qword ptr [rsp + 0x18]", "jmp 0x3914f78")
seq(0x3914f70, "mov r14, rax", "test rbp, rbp", "je 0x3914f87",
    "imul rsi, rbp, 0x38", "mov rdi, rbx", "xor edx, edx")
seq(0x43bbeb6, "mov r8d, 8", "mov r9d, 0x38")
seq(0x35c355e, "mov qword ptr [rax], r15", "mov qword ptr [rax + 8], r14",
    "mov qword ptr [rax + 0x10], r12", "xorps xmm0, xmm0", "movups xmmword ptr [rax + 0x18], xmm0")
seq(0x35c35e0, "mov rbx, rax", "test r15, r15", "je 0x35c35f7",
    "imul rsi, r15, 0x38", "mov rdi, r14", "xor edx, edx")
seq(0x3d9e17e, "lea rcx, [rdx + 0x18]", "add r14, qword ptr [rdx + 0x10]", "jae 0x3d9e170")
seq(0x3d9e1ff, "mov r14, qword ptr [rdi + 0x18]", "test r14, r14", "je 0x3d9e220",
    "mov qword ptr [r14 + 0x20], 0", "jmp 0x3d9e229")
seq(0x3d9e229, "mov rbx, qword ptr [rdi]", "mov rax, qword ptr [rdi + 8]",
    "mov qword ptr [rsp + 0x18], rax", "mov r12, qword ptr [rdi + 0x10]",
    "mov esi, 0x28", "xor edx, edx", "call r15")
seq(0x3d9e263, "imul rdi, r13, 0x38", "add rdi, qword ptr [r15 + 8]",
    "imul rdx, r12, 0x38", "mov rsi, qword ptr [rsp + 0x18]")
seq(0x3d9e27a, "add r13, r12", "mov qword ptr [r15 + 0x10], r13")
seq(0x3d9e294, "imul rsi, rbx, 0x38", "mov rdi, qword ptr [rsp + 0x18]", "xor edx, edx", "call r15")
seq(0x3d9e2a7, "mov ecx, 8", "mov r8d, 0x38", "mov rdi, r15", "mov rsi, r13", "mov rdx, r12")
seq(0x3d9e31d, "mov ecx, 8", "mov r8d, 0x38", "mov rdi, r13", "mov rdx, r14")
seq(0x3d9e338, "mov r12, rax", "mov qword ptr [rsp], r14", "mov rax, qword ptr [rsp + 0x20]",
    "mov qword ptr [rsp + 8], rax", "mov qword ptr [rsp + 0x10], rbp",
    "test rbx, rbx", "je 0x3d9e364", "imul rsi, rbx, 0x38",
    "mov rdi, qword ptr [rsp + 0x18]", "xor edx, edx")
seq(0x3d9e364, "mov rdi, rsp", "call 0x4591d90", "jmp 0x3d9e37b",
    "mov r12, rax", "lea rdi, [rsp + 0x28]", "call 0x4591d90", "mov rdi, r12")
seq(0x4591dd8, "mov r13, qword ptr [r14 + 0x18]", "mov qword ptr [rbx], r13")
seq(0x4591e14, "mov rdi, qword ptr [r14 + 8]", "imul rsi, rax, 0x38", "xor edx, edx", "call r12")
seq(0x3c6dc76, "lea rdi, [rsp + 0x50]", "lea rsi, [rsp + 0x10]")
seq(0x3c6dd9c, "mov rbx, rax", "mov rax, qword ptr [rsp + 0x50]", "test rax, rax",
    "je 0x3c6ddbd", "mov r14, qword ptr [rsp + 0x58]", "imul rsi, rax, 0x38",
    "mov rdi, r14", "xor edx, edx")
seq(0x3d9d387, "mov r8d, 0x28")
print("PASS 56-byte copy/release, 40-byte node, separate output owner")

# Corrupt only the LSDA in memory. Redirect to another genuine pad in this FDE.
for a, call, before, after, expected in [
        (E,0x3d9e2bb,b'\x88\x05',b'\xbe\x05',0x3d9e338),
        (F,0x3914f1c,b'\xfc\x02',b'\x90\x03',0x3914f5c)]:
    raw = read(lsda[a], 56)
    assert raw.count(before) == 1
    changed = decode(a, raw.replace(before, after))
    try:
        route(changed, call, expected)
    except ValueError as exc:
        print("REJECT", exc)
    else:
        raise AssertionError("corrupt LSDA accepted")
