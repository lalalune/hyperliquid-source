"""Static Linux x86-64 #115 entry check. Run from repository root."""
from pathlib import Path
import hashlib
import subprocess
import sys
import capstone

if not __debug__:
    raise SystemExit("assertions required")
node = "artifacts/node/115/hl-node"
image = Path(node).read_bytes()
digest = hashlib.sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #115", digest, sys.version.split()[0], capstone.__version__)
print(subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])


def records(option, *patterns):
    lines = subprocess.check_output(["readelf", option, node], text=True).splitlines()
    for pattern in patterns:
        hit, = [line for line in lines if pattern in line]
        print(hit)


records("-WS", ".text             PROGBITS        0000000001419300 1418300")
records("-Wr", "00000000064dfb50  0000000c00000006 R_X86_64_GLOB_DAT",
        "00000000064df568  0000000800000006 R_X86_64_GLOB_DAT")
pairs = [(0x455a430, 0x4557cc0, 0x2e3, 0x64dfb50, 5),
         (0x45789c0, 0x457a650, 0x236, 0x64df568, 9)]
bounds = [(0x44d7b10, 0x44d7f07), (0x3689fd0, 0x368a570), (0x36898b0, 0x3689fc5),
          (0x3ce4f30, 0x3ce53cc), (0x3ce8580, 0x3ce8a25)]
bounds.extend((x, x+n) for a,b,n,_,_ in pairs for x in (a,b))
records("-wf", *(f"pc={a:016x}..{b:016x}" for a,b in bounds))
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def read(a, b):
    return image[a-4096:b-4096]


def compare(a, b, size, got, count, second, verbose=False):
    def resolve(base, data):
        buf = bytearray(data)
        refs = []
        for i in decoder.disasm(data, base):
            if verbose:
                print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
            for op in i.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    assert i.address+i.size+i.disp == got and i.disp_size == 4
                    offset = i.address-base+i.disp_offset
                    refs.append(offset)
                    buf[offset:offset+4] = got.to_bytes(4, 'little')
        assert i.address+i.size == base+size and len(refs) == count
        return buf, refs
    first = read(a,a+size)
    lhs, offsets = resolve(a,first)
    assert (lhs, offsets) == resolve(b,second)
    if verbose:
        print("target peers", hex(a), hex(b), "size", size, "raw differences",
              sum(x!=y for x,y in zip(first,second)), "resolved differences 0", hex(got), offsets)
    return offsets


def reject(fn, data, pos):
    bad = bytearray(data)
    bad[pos] ^= 1
    try:
        fn(bytes(bad))
    except AssertionError:
        print("rejected bit flip at offset", hex(pos))
        return
    raise AssertionError("accepted corruption")


for pair in pairs:
    a,b,n,_,_ = pair
    data = read(b,b+n)
    offsets = compare(*pair,data,True)
    for pos in [0,*offsets]:
        reject(lambda buf: compare(*pair,buf),data,pos)

ranges = [(0x44d7daa,0x44d7db1), (0x44d7e05,0x44d7ec1),
          (0x3689fd0,0x368a003), (0x36898b0,0x36898f4),
          (0x3ce4f30,0x3ce4f55), (0x3ce503d,0x3ce505b), (0x3ce50b6,0x3ce5145),
          (0x3ce5189,0x3ce521f), (0x3ce5352,0x3ce5383),
          (0x3ce8580,0x3ce85b2), (0x3ce869f,0x3ce86b9), (0x3ce871e,0x3ce87ad),
          (0x3ce87f1,0x3ce8878), (0x3ce89ab,0x3ce89dc)]
code = {}
for a,b in ranges:
    for i in decoder.disasm(read(a,b),a):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        code[i.address] = i
    assert i.address+i.size == b
for va, text in {
    0x44d7e54:"call 0x3689fd0", 0x44d7ea4:"call 0x36898b0",
    0x3689feb:"call 0x3ce4f30", 0x36898d7:"call 0x3ce8580",
    0x3689ff0:"cmp dword ptr [rsp + 8], 2", 0x36898e0:"cmp qword ptr [rsp + 0x28], rax",
    0x3ce5043:"call 0x455a430", 0x3ce86a5:"call 0x4557cc0",
    0x3ce50e2:"imul rax, rcx, 0x68", 0x3ce874a:"imul rax, rcx, 0x68",
    0x3ce512b:"jae 0x3ce5189", 0x3ce8793:"jae 0x3ce87f1",
    0x3ce51a6:"call 0x45789c0", 0x3ce880e:"call 0x457a650",
}.items():
    def validate(buf):
        ins, = decoder.disasm(buf,va)
        assert ins.mnemonic+" "+ins.op_str == text
    validate(code[va].bytes)
    reject(validate,code[va].bytes,len(code[va].bytes)-1)
