"""Static #115 snapshot ABI, selected control transfers and exception regions."""
import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3927", digest)
elf = ELFFile(open("artifacts/node/115/hl-node", "rb"))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
code = elf.get_section_by_name(".text")
bias = code["sh_addr"] - code["sh_offset"]
fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    fields = line.split()
    fde[int(fields[0], 16)] = fields
driver, scope, get = 0x5a34440, 0x4f19fa0, 0x4fbcb40
tree, ring = 0x522c0f0, 0x584b8e0
bounds = {driver: 0x5a3539f, scope: 0x4f1a938, get: 0x4fbd40a,
          tree: 0x522c53c, ring: 0x584bc78, 0x5a451c0: 0x5a451ec,
          0x4f304b0: 0x4f304dc, 0x4f31950: 0x4f3197c, 0x4f32140: 0x4f3216c}
ins = {}
for start, end in bounds.items():
    assert int(fde[start][1], 16) == end
    for i in md.disasm(raw[start-bias:end-bias], start):
        ins[i.address] = i
    assert i.address + i.size == end
    print(f"FDE {start:x}..{end:x} record={fde[start][4]}")

def check(a, expected):
    i = ins[a]
    assert i.mnemonic + " " + i.op_str == expected, (hex(a), i.mnemonic, i.op_str)
    print(f"{a:x} {i.bytes.hex()} {expected}")

rel = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if kind == 8 and a in (0x64b8a20, 0x64df4a0, 0x64df830, 0x64e0fe8, 0x64e1028, 0x64e7058)}
assert raw[rel[0x64b8a20]:rel[0x64b8a20]+16] == b"node/src/node.rs"
assert struct.unpack_from("<QII", raw, 0x64b8a28-8192) == (16, 652, 42)
assert raw[0x93b00c:0x93b031] == b"getspawn_slow_abci_driver_apply_block"
for a, s in {
    0x5a34dd1:"mov rsi, qword ptr [rax + 0xa0]", 0x5a34dd8:"lea rdx, [rsi + 0x10]",
    0x5a34dfa:"add rsi, 0x140", 0x5a34e01:"lea rdi, [rsp + 0x190]",
    0x5a34e09:"lea rcx, [rsp + 0x40]", 0x5a34e18:"call 0x4f19fa0",
    0x4f19fb9:"cmp byte ptr [rsi + 0x20], 0", 0x4f19fbd:"je 0x4f1a016",
    0x4f1a019:"mov rsi, rdx", 0x4f1a01c:"mov rdx, rcx", 0x4f1a01f:"call 0x4fbcb40",
    0x4f1a0c8:"mov qword ptr [rsp + 0x128], rdx", 0x4f1a0d0:"mov qword ptr [rsp + 0x130], rcx",
    0x4f1a809:"mov rdi, r14", 0x4f1a80c:"mov rsi, qword ptr [rsp + 0x128]",
    0x4f1a814:"mov rdx, qword ptr [rsp + 0x130]", 0x4f1a81c:"call 0x4fbcb40",
    0x4f1a829:"call 0x4ecd950", 0x4fbcb59:"mov r14, rsi",
    0x4fbcb5c:"mov qword ptr [rsp + 0x110], rdi", 0x4fbcb7b:"lea r13, [r14 + 0x6a8]",
    0x4fbcbba:"mov qword ptr [rsp + 0xe8], r13",
    0x4fbcc25:"cmp dword ptr [r14 + 0x128], 0x3b9aca00", 0x4fbcc30:"jne 0x4fbccee",
    0x4fbcc3f:"cmp rax, qword ptr [r14 + 0x6c0]", 0x4fbcc46:"jno 0x4fbcdba",
    0x4fbcd73:"cmp rax, qword ptr [r14 + 0x6c0]", 0x4fbcd7a:"jno 0x4fbcdf4",
    0x4fbcc3d:"xor eax, eax", 0x4fbcd52:"xor eax, eax",
    0x4fbcc56:"cmp qword ptr [r14 + 0x6d8], 0", 0x4fbcc5e:"je 0x4fbce31",
    0x4fbcd86:"cmp qword ptr [r14 + 0x6d8], 0", 0x4fbcd8e:"je 0x4fbceb3",
    0x4fbcc64:"mov rsi, qword ptr [r14 + 0x6c8]", 0x4fbcd94:"mov rsi, qword ptr [r14 + 0x6c8]",
    0x4fbcc74:"mov rdx, qword ptr [r14 + 0x6d0]", 0x4fbcda4:"mov rdx, qword ptr [r14 + 0x6d0]",
    0x4fbcdba:"lea rsi, [r14 + 0x6c0]", 0x4fbcdf4:"lea rsi, [r14 + 0x6c0]",
    0x4fbcc6e:"je 0x4fbd33c", 0x4fbcd9e:"je 0x4fbd33c",
    0x522c115:"mov rsi, qword ptr [rsi + 0x1c8]", 0x522c127:"call 0x522c0f0",
    0x522c385:"lea rcx, [r9 + 0xe4]", 0x522c38c:"lea rdx, [rax + 8]",
    0x522c41a:"add rcx, 0x14", 0x584b8f1:"mov r14, qword ptr [rsi + 0x18]",
    0x584b8f5:"mov ecx, 0x28", 0x584b961:"mov rcx, qword ptr [rsi + 0x10]",
    0x4fbcea5:"lock xadd qword ptr [r14 + 0x6a8], rax", 0x4fbd05d:"lock xadd qword ptr [rcx], rax",
    0x4fbd189:"mov edi, 0x32", 0x4fbd289:"mov rax, qword ptr [rsp + 0x110]",
    0x5a34eb6:"lea rcx, [rsp + 0x190]", 0x5a34ebe:"mov qword ptr [rsp + 0x78], rcx",
    0x5a34f03:"lea rsi, [rsp + 0x40]", 0x5a34f0d:"call 0x4e47900",
    0x5a34fb8:"mov rax, qword ptr [rsp + 0x1a0]", 0x5a34fc0:"movabs rcx, 0x8000000000000000",
    0x5a34fcd:"jne 0x5a34fe0", 0x5a34fcf:"lea rdi, [rsp + 0x1a8]",
    0x5a34fd7:"call 0x5245460", 0x5a34fe3:"je 0x5a34ffd",
    0x5a34fed:"shl rax, 3", 0x5a34ff1:"lea rsi, [rax + rax*4]",
    0x5a35207:"lea rdi, [rsp + 0x190]", 0x5a3520f:"call 0x5a451c0",
    0x4fbd386:"call 0x4f304b0", 0x4fbd38b:"jmp 0x4fbd3d6",
    0x4fbd3e5:"lock xadd qword ptr [rdi], rax", 0x4fbd3f7:"call 0x63f0a50",
}.items():
    check(a, s)

def slot(i):
    return i.address+i.size+i.operands[-1].mem.disp

for a, target in [(0x5a34ddc,0x93b00c),(0x5a34e11,0x64b8a20),(0x5a34e74,0x93b00f)]:
    assert slot(ins[a]) == target
for a, dest in [(0x4fbd343,0x1680c10),(0x4fbd18e,0x1562120),(0x4fbd21e,0x4771f70),
                (0x4fbd3fc,0x5bb2110),(0x5a34ff7,0x635de30)]:
    assert rel[slot(ins[a])] == dest
    print(f"{a:x} via {slot(ins[a]):x} -> {dest:x}")

def pads(start):
    pos = int(fde[start][6],16)
    def leb():
        nonlocal pos
        result = shift = 0
        while True:
            x = raw[pos]
            pos += 1
            result |= (x & 127) << shift
            if x < 128:
                return result
            shift += 7
    assert raw[pos:pos+2] == b"\xff\x9b"
    pos += 2
    leb()
    assert leb() == 1
    end = leb()+pos
    while pos < end:
        lo = start+leb()
        hi, pad, action = lo+leb(), leb(), leb()
        yield lo, hi, start+pad, action
    assert pos == end

for start, sites in [(driver,{0x5a34e18:0x5a3521b,0x5a34e49:0x5a35204,0x5a34f0d:0x5a35204,
                             0x5a34fb3:0x5a351fd,0x5a34fd7:0x5a3521b}),
                     (get,{**dict.fromkeys([0x4fbcc80,0x4fbcdb0,0x4fbcdc9,0x4fbce03,0x4fbd343],0x4fbd3d3),
                           0x4fbcf81:0x4fbd37b,0x4fbd0af:0x4fbd38d,0x4fbd18e:0x4fbd34b,0x4fbd21e:0x4fbd366})]:
    table = list(pads(start))
    for site, expected in sites.items():
        assert ins[site].mnemonic == "call"
        [(lo, hi, pad, action)] = [row for row in table if row[0]<=site<row[1]]
        assert (pad,action) == (expected,0)
        print(f"LSDA {site:x} in {lo:x}..{hi:x} -> {pad:x} action={action}")
for base in (0x5a451c0,0x4f304b0,0x4f31950,0x4f32140):
    check(base,"mov rax, qword ptr [rdi + 0x10]")
    check(base+16,"jmp 0x5245460")
    assert rel[slot(ins[base+37])] == 0x635de30

# Propagate word origins through straight-line copy blocks only.
def project(timed, variant, changes):
    mem = {("r14", a): (f"s{a:x}",) for a in range(0x6b0,0x6f0,8)}
    regs = {}
    def block(start, stop):
        pc = start
        while pc < stop:
            i = changes.get(pc, ins[pc])
            pc += i.size
            assert i.mnemonic in ("mov","movapd","movaps","movsd","movupd","movups","movabs")
            dst, src = i.operands
            def key(op):
                return (i.reg_name(op.mem.base), op.mem.disp)
            if src.type == 1:
                val = regs[i.reg_name(src.reg)]
            elif src.type == 2:
                val = (hex(src.imm % (1<<64)),)
            else:
                base, off = key(src)
                val = sum((mem.get((base,k),("undefined",)) for k in range(off,off+src.size,8)),())
            if dst.type == 1:
                regs[i.reg_name(dst.reg)] = val
            else:
                base, off = key(dst)
                for n, word in enumerate(val):
                    mem[base,off+8*n] = (word,)
        assert pc == stop
    def clone(site, dest, words):
        i = changes.get(site,ins[site])
        assert i.mnemonic == "call" and i.operands[0].imm == dest, "clone edge"
        addr = ins[site-5] if dest == tree else ins[site-8]
        assert addr.mnemonic == "lea" and addr.op_str.startswith("rdi, [rsp")
        for n, word in enumerate(words):
            mem["rsp",addr.operands[1].mem.disp+8*n] = (word,)
    if timed:
        block(0x4fbcd6c,0x4fbcd73)
    else:
        block(0x4fbcc36,0x4fbcc3d)
    if variant == "ring":
        clone(0x4fbce03 if timed else 0x4fbcdc9,ring,["cap","ptr","head","len"])
        block(*( (0x4fbce08,0x4fbce2c) if timed else (0x4fbcdce,0x4fbcdf2) ))
        middle = ["cap","ptr","head","len"]
    else:
        block(*( (0x4fbcd7c,0x4fbcd86) if timed else (0x4fbcc4c,0x4fbcc56) ))
        if variant == "tree":
            clone(0x4fbcdb0 if timed else 0x4fbcc80,tree,["root","height","len"])
            middle = ["0x8000000000000000","root","height","len"]
        else:
            block(*( (0x4fbceb3,0x4fbcec5) if timed else (0x4fbce31,0x4fbce43) ))
            middle = ["0x8000000000000000","0x0","undefined","0x0"]
    if timed:
        block(0x4fbcec5,0x4fbcf2f)
        block(0x4fbd00c,0x4fbd044)
    else:
        block(0x4fbce43,0x4fbce95)
    block(0x4fbd114,0x4fbd14c)
    block(0x4fbd194,0x4fbd1ce)
    block(0x4fbd275,0x4fbd289)
    block(0x4fbd291,0x4fbd2a0)
    result = [mem.get(("rax",k),("missing",))[0] for k in range(0,64,8)]
    assert result == ["s6b0","s6b8"]+middle+["s6e0","s6e8"], "result layout"
    return result

for timed in [False,True]:
    for variant in ("ring","tree","empty"):
        print("projection",timed,variant,*project(timed,variant,{}))
for site, variant, error in [(0x4fbcdc9,"ring","clone edge"),(0x4fbd291,"tree","result layout")]:
    damaged = bytearray(ins[site].bytes)
    damaged[-1] ^= 0x10
    bad = next(md.disasm(bytes(damaged),site))
    try:
        project(False,variant,{site:bad})
    except AssertionError as e:
        assert str(e) == error
        print(f"rejected {site:x} {bad.mnemonic} {bad.op_str}: {error}")
    else:
        raise AssertionError("accepted mutation")

obj = ELFFile(open(sys.argv[1],"rb"))
for name, anchors in {
    "snapshot":["[rsi + 0x6b0]","[rsi + 0x6c0]","[r14 + 0x6c8]","[r14 + 0x6d0]",
                "[r14 + 0x6d8]","[r14 + 0x6e0]","0x8000000000000000","ecx, 0x28",
                "[rbx + 0x10]","[rbx + 0x18]","[rbx + 0x20]","[rbx + 0x28]","[rbx + 0x30]"],
    "release":["[rdi + 0x10]","[rdi + 0x18]","neg rdx","jo 0x","shl rcx, 3","[rcx + rcx*4]"]
}.items():
    data = obj.get_section_by_name(".text."+name).data()
    lines = [f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in md.disasm(data,0)]
    print(name,len(data),"bytes")
    for anchor in anchors:
        matches = [line for line in lines if anchor in line]
        assert matches, anchor
        print(matches[0])
