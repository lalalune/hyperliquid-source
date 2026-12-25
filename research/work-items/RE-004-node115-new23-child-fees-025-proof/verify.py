"""Static #115 FeeRow.T -> (unsigned key, sparse UserFeeBucket) witness."""
import csv
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKETS = Path(__file__).resolve().parent.parent
digest = lambda b: hashlib.sha256(b).hexdigest()
stream = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64"
print("node115", SHA)
sections = {n: elf.get_section_by_name(n) for n in (".text", ".eh_frame", ".rodata")}


def read(va, size, name=".text"):
    sec = sections[name]
    offset = va - sec["sh_addr"]
    assert 0 <= offset <= sec["sh_size"] - size
    stream.seek(sec["sh_offset"] + offset)
    return stream.read(size)


row, seq, pair = 0x54990e0, 0x5280260, 0x5318360
owned, borrowed = 0x549a720, 0x549b060
starts = {0x56795d0, 0x528ece0, 0x5498990, 0x52c82b0, row, seq, pair, owned, borrowed, 0x531f560, 0x53206b0,
          0x57d00b0, 0x57cfd20, 0x57d08e0}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code, bodies, successors = {}, {}, {}
with open("work/index/node-115-fde.tsv") as index:
    for record in csv.DictReader(index, delimiter="\t"):
        start = int(record["start_va"], 16)
        if start not in starts:
            continue
        fde = int(record["fde_va"], 16)
        length, back, delta, size = struct.unpack("<IIiI", read(fde, 16, ".eh_frame"))
        assert length >= 12 and fde + 4 - back == int(record["cie_va"], 16)
        assert fde + 8 + delta == start and start + size == int(record["end_va"], 16)
        bodies[start] = read(start, size)
        ins = list(md.disasm(bodies[start], start))
        assert sum(i.size for i in ins) == size
        local = {i.address for i in ins}
        for i in ins:
            a = i.address
            code[a] = i
            edges = set()
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                edges.add(i.operands[0].imm)
            if i.mnemonic not in ("jmp", "ret", "int3", "ud2"):
                edges.add(a + i.size)
            successors[a] = edges & local
        print(f"FDE {fde:x} {start:x}..{start+size:x} bytes={size} ins={len(ins)}")
assert bodies.keys() == starts


def route(first, *via):
    for last in via:
        seen, todo = set(), [first]
        while todo:
            a = todo.pop()
            if a == last:
                break
            seen.add(a)
            todo.extend(successors[a] - seen)
        else:
            raise ValueError(f"no CFG path {first:x}->{last:x}")
        first = last


def op(a):
    return (code[a].mnemonic + " " + code[a].op_str).replace(" ", "")


def check(a, expected):
    assert op(a) == expected.replace(" ", ""), (hex(a), op(a), expected)


def target(a):
    i = code[a]
    assert i.mnemonic == "call" and i.bytes[0] == 0xe8
    return i.operands[0].imm


def key(a, size=1):
    i = code[a]
    assert i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip")
    return read(i.address + i.size + i.disp, size, ".rodata")


def compare(start, src, fields):
    dst = bodies[start]
    assert len(src) == len(dst)
    diff = {i for i in range(len(src)) if src[i] != dst[i]}
    offsets = {k for r in fields for k in range(r["offset"], r["offset"] + r["width"])}
    assert diff <= offsets and len(offsets) == 4 * len(fields)
    print(f"raw {start:x} equal={len(src)-len(diff)}/{len(src)} fields={len(fields)} "
          f"outside_diff={len(diff-offsets)} diff=" + ",".join(map(str, sorted(diff))))


registry = json.loads(Path("research/byte-windows/dep-vendored-crates-06.json").read_text())
entry, = [r for r in registry["windows"] if r["start"] == seq]
source = entry["source"]
off = source["offset"]
raw = Path(source["path"]).read_bytes()[off:off+len(bodies[seq])]
assert digest(raw) == source["body_sha256"] and digest(bodies[seq]) == entry["target_body_sha256"]
fields = json.loads(Path(entry["evidence"]).read_text())
for part in entry["relocations"]["pointer"]:
    fields = fields[part]
compare(seq, raw, fields)
for site in (0x52804be, 0x5280566, 0x5280630):
    k = site + 1 - seq
    assert {"type": 4, "offset": k, "width": 4, "addend": -4} in fields
    print(f"PLT32 +{k} source={raw[k:k+4].hex()} target={bodies[seq][k:k+4].hex()} -> {target(site):x}")

child = PACKETS / "RE-004-i3913-b-bucket"
built = bytes.fromhex((child / "source.hex").read_text())
for r in json.loads((child / "records.json").read_text())["records"]:
    a = r["start"]
    src = built[r["source_offset"]:r["source_offset"] + len(bodies[a])]
    assert digest(src) == r["source_body_sha256"] and digest(bodies[a]) == r["target_body_sha256"]
    compare(a, src, r["relocations"])

# Each group is a path within one FDE, with calls treated as returning.
def witness(start, steps):
    route(start, *steps)
    for a, expected in steps.items():
        if isinstance(expected, int):
            assert target(a) == expected, hex(a)
        else:
            check(a, expected)


witness(0x56795d0, {
    0x56799b9: "mov edx, 0xb", 0x56799c1: 0x57cf860,
    0x56799d0: "lea rdx,[r15+0xb0]", 0x56799dd: 0x528ece0})
route(0x56795d0, 0x56799b2, 0x56799b9)
assert key(0x56799b2, 11) == b"user_states"
witness(0x528ece0, {0x528f275: "mov rsi,r14", 0x528f27b: row})
witness(row, {
    0x54990f1: "mov r15,rsi", 0x5499136: "mov rax,r15", 0x5499140: "mov r13,rax",
    0x549943d: "lea rdi,[r13+0xa0]", 0x5499444: 0x4e086d0,
    0x549945f: "mov edx,1", 0x5499467: 0x57cf860,
    0x5499472: "lea rax,[r13+0xa0]", 0x549952a: "mov rdx,qword ptr [r13+0xa8]",
    0x5499531: "imul rdi,rcx,0x38", 0x5499535: "add rdi,rdx",
    0x5499546: "mov r8d,2", 0x549954c: "mov qword ptr [rsp],r8",
    0x5499550: "mov qword ptr [rsp+8],rdi", 0x5499581: "mov rdx,rsp",
    0x5499587: seq})
route(0x5499444, 0x5499458, 0x549945f)
witness(seq, {
    0x5280271: "mov rax,rdx", 0x528027a: "cmp qword ptr [rdx],2",
    0x52802c6: "movups xmm0,xmmword ptr [rax]",
    0x52802ed: "movups xmmword ptr [rsp+0xd0],xmm0", 0x52802ff: 0x57ceba0,
    0x5280315: "movabs r14,0x8000000000000000", 0x5280359: "mov qword ptr [rsp+0x78],r14",
    0x52803ed: "mov r13,qword ptr [rsp+0xd8]", 0x5280400: "jne 0x5280434",
    0x5280434: "lea rax,[r13+0x38]", 0x5280438: "mov qword ptr [rsp+0xd8],rax",
    0x5280440: "lea rbx,[r13+8]", 0x5280486: "cmp qword ptr [rsp+0x78],rax",
    0x528048b: "jne 0x52804b0", 0x5280523: "mov byte ptr [rax+rsi],0x92",
    0x5280552: "mov dword ptr [rsp+0x60],2", 0x528055a: "mov rdx,qword ptr [r13]",
    0x5280566: 0x531f560, 0x5280591: "je 0x5280627",
    0x528062a: "mov rsi,rbx", 0x5280630: borrowed})
witness(0x531f560, {0x531f587: "jno 0x531f592", 0x531f58d: "jmp 0x531f62f",
                    0x531f635: 0x57d00b0})
witness(0x57d00b0, {0x57d00be: "cmp rdx,0x100", 0x57d0109: "cmp rdx,0x10000",
                    0x57d0139: "shr rax,0x20", 0x57d013d: "jne 0x57d0181",
                    0x57d0181: "mov rsi,rdx", 0x57d0184: 0x57d08e0})
witness(0x57d08e0, {0x57d090b: "mov byte ptr [rcx+rax],0xcf", 0x57d09c7: "bswap rsi",
                    0x57d09ce: "mov qword ptr [rcx+rax],rsi"})
print("user_states +0xb0 -> 528ece0 -> 54990e0 T +0xa0 -> 5280260 stride=56")
print("borrowed 92 [entry+0] -> 531f560 -> 57d00b0 -> 57d08e0 cf BE64; entry+8 -> 549b060")

# Independent inline T and pair path in the owned writer.
witness(0x5498990, {0x5498dab: "mov byte ptr [rcx+rsi],0x54",
                    0x5498db6: "lea rax,[r14+0xa0]", 0x5498e4e: "imul rdi,rcx,0x38",
                    0x5498ea7: 0x52c82b0})
witness(0x52c82b0, {0x52c8489: "lea rcx,[rax+0x38]", 0x52c8495: "lea rdx,[rax+8]",
                    0x52c84bf: "mov rsi,rax", 0x52c84c5: pair})
witness(pair, {0x531836e: "mov rbp,rdx", 0x5318371: "mov rdx,rsi",
               0x531839c: "mov byte ptr [rax+rsi],0x92", 0x53183d8: 0x53206b0,
               0x53183f9: "je 0x531848d", 0x5318492: "mov rsi,rbp", 0x5318498: owned})
witness(0x53206b0, {0x53206dd: "jmp 0x532077f", 0x532077f: "mov rdx,qword ptr [rdx]",
                    0x5320788: 0x57cfd20})
witness(0x57cfd20, {0x57cfdba: "shr rcx,0x20", 0x57cfe6a: "mov byte ptr [rdi+r9],0xcf",
                    0x57cfe76: "bswap rdx"})
print("owned T 5498990 -> 52c82b0 -> 5318360 92 entry -> 53206b0 -> 57cfd20; entry+8 -> 549a720")

for a, writer in [(owned, 0x57cfd20), (borrowed, 0x57d00b0)]:
    body = [i for va, i in code.items() if a <= va < a+len(bodies[a])]
    loads = [i.operands[1].mem.disp for i in body if i.mnemonic == "mov"
             and ", qword ptr [rsi" in i.op_str and i.address < a+96]
    assert loads == list(range(0, 48, 8))
    calls = [i.address for i in body if i.mnemonic == "call" and target(i.address) == writer]
    assert len(calls) == 6
    route(a, *calls)
    print(f"{a:x} entry offsets={[8+d for d in loads]} uint={writer:x} calls={len(calls)}")

inline = bytes(code[a].operands[1].imm for a in
               (0x549a7f4, 0x549a852, 0x549a8b0, 0x549a90e, 0x549a976, 0x549a9cd))
refs = (0x549b122, 0x549b16b, 0x549b1b4, 0x549b1fd, 0x549b24b, 0x549b28f)
names = b"".join(key(a) for a in refs)
assert names == inline == b"VUCrFT"
assert code[refs[-1]].disp + refs[-1] + code[refs[-1]].size == 0x929bf7


def validate(tag, payload, destination):
    if tag != inline[-1:]:
        raise ValueError("T differs from inline peer")
    if payload + len(names)*8 != code[0x5280434].operands[1].mem.disp:
        raise ValueError("payload does not fill stride")
    if destination != borrowed:
        raise ValueError("wrong borrowed writer")


tag = key(0x5499458)
payload = code[0x5280440].operands[1].mem.disp
destination = target(0x5280630)
validate(tag, payload, destination)
print("T ->", names.decode())
for bad in [(tag.lower(), payload, destination), (tag, payload+8, destination),
            (tag, payload, target(0x5318498))]:
    try:
        validate(*bad)
    except ValueError as error:
        print("rejected", error)
    else:
        raise RuntimeError("corrupt evidence accepted")
