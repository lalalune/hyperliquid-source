"""Check the two distinct error exits and default retry bindings."""
from pathlib import Path
import sys
import struct
import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'RE-009-node115-db-shard-guards'))
from verify import SHA256, at, load_image, require, sha

im = load_image()
print('Linux x86-64 #115', SHA256, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
a,end = im.exact_fde(0x38c51f0)
raw = at(im,a,end-a)
require(end == 0x38c56e4 and sha(raw) ==
        '9746fa874dd89ce40af6a18511af67984172e094bb41851fa823f36e77d03902','caller')
print(hex(a),hex(end),sha(raw))
code = {i.address:i for i in md.disasm(raw,a)}
require(sum(i.size for i in code.values()) == len(raw),'complete decoding')
for i in code.values():
    if any(l <= i.address < h for l,h in [
        (0x38c5217,0x38c5232),(0x38c529f,0x38c52b0),(0x38c5493,0x38c5545),
        (0x38c55c4,0x38c55e0)]):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')

edges = {
    0x38c5217: ('call',0x4468e30), 0x38c522c: ('jo',0x38c55ce),
    0x38c529f: ('call',0x3d5dab0), 0x38c52aa: ('je',0x38c5537),
    0x38c5498: ('mov',0x64e0928), 0x38c549f: ('jmp',0x38c54c5),
    0x38c54bf: ('je',0x38c5554), 0x38c54eb: ('je',0x38c551f),
    0x38c5504: ('lea',0x4659e8), 0x38c550d: ('call',0x1561530),
    0x38c5515: ('je',0x38c551f), 0x38c5522: ('je',0x38c54b0),
    0x38c5532: ('jmp',0x38c54b0), 0x38c553f: ('je',0x38c55cc)}
def check(va,b):
    i = next(md.disasm(b,va))
    op = i.operands[-1]
    if op.type == capstone.CS_OP_MEM:
        require(op.mem.base == capstone.x86.X86_REG_RIP,'RIP')
        dst = va+i.size+op.mem.disp
    else:
        dst = op.imm
    require((i.mnemonic,dst)==edges[va],'wrong edge')

for va in edges:
    i = code[va]
    check(va,i.bytes)
    bad = bytearray(i.bytes)
    bad[i.disp_offset or i.imm_offset] ^= 1
    try:
        check(va,bad)
    except ValueError:
        continue
    raise ValueError('accepted corrupted operand')
require(im.relative()[0x64e0928]==0x1500a60,'directory slot')
for v in [0x1500a60,0x4468e30,0x1561530]:
    _,e = im.exact_fde(v)
    print(hex(v),hex(e),sha(at(im,v,e-v)))
for va,text in {0x38c54e6:'call r14',0x38c54fa:'mov edx, 0xa',0x38c550b:'xor ecx, ecx',
                0x38c551d:'call qword ptr [rcx]',0x38c55cc:'xor eax, eax'}.items():
    i = code[va]
    require(i.mnemonic+' '+i.op_str==text,'operand')
require(at(im,0x4659e8,10)==b'remove_dir','operation')
delays = at(im,0x467738,24)
require(struct.unpack('<ddd',delays)==(.001,.05,1.),'retry')
print('remove_dir', delays.hex(), 'rejected operand changes',len(edges))
