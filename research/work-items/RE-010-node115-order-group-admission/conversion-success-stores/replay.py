"""Decode store and caller copy widths and addresses. Only Rust runs."""
import hashlib, itertools, random, struct, subprocess, sys
from pathlib import Path
import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_OP_IMM

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, cs.__version__, sys.version)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end in [(0x517b760,0x517b79b),(0x517b851,0x517b88c),
                   (0x517ba3c,0x517bae0),(0x517bb3a,0x517bb44),
                   (0x517bb8a,0x517bb97),(0x517bf01,0x517bf81),
                   (0x59318a5,0x5931903)]:
    for i in md.disasm(data[start-4096:end-4096],start):
        assert i.address == start
        code[start] = i
        print(hex(start),i.bytes.hex(),i.mnemonic,i.op_str)
        start += i.size
    assert start == end
for va, op, arg in [(0x59318bc,'call',0x517b760),(0x517ba64,'je',0x517babc),
                    (0x517ba7e,'call',0x593d920),(0x517bb3a,'add',37),
                    (0x517bb8a,'xor',1),(0x517bb8e,'shr',56),
                    (0x517bf1b,'jne',0x517bf81),(0x517bf7c,'jmp',0x517b83c)]:
    assert (code[va].mnemonic,code[va].operands[-1].imm) == (op,arg)
assert code[0x517bf1f].op_str == 'r12, qword ptr [rsp + 0x40]'
assert code[0x517bf24].mnemonic == 'setbe'

def le(n):
    return n.to_bytes(8,'little')

def moves(pc, end, regs, mem, change=None):
    while pc < end:
        i = code[pc]
        if pc == change:
            raw = bytearray(i.bytes)
            raw[i.disp_offset] ^= 1
            i = next(md.disasm(bytes(raw),pc))
        assert i.mnemonic in ('mov','movzx','movdqu','movups')
        dst, src = i.operands
        if src.type == X86_OP_MEM:
            off = src.mem.disp
            v = mem[i.reg_name(src.mem.base)][off:off+src.size]
        elif src.type == X86_OP_IMM:
            v = le(src.imm)
        else:
            name = i.reg_name(src.reg)
            v = regs['rax' if name == 'al' else name]
        if dst.type == X86_OP_MEM:
            off = dst.mem.disp
            assert len(v) >= dst.size
            mem[i.reg_name(dst.mem.base)][off:off+dst.size] = v[:dst.size]
        else:
            regs[i.reg_name(dst.reg).replace('eax','rax')] = v.ljust(dst.size,b'\0')
        pc += i.size
    assert pc == end

def trace(row, scratch, asset, price, lots, step, trigger, change=None):
    # Live-ins from the logged spills. For triggers the helper replaces
    # eight bytes, retaining the high byte of the overlapping +1 load.
    pair = row[:1]+row[1:9]
    if row[9] != 2:
        pair = le(trigger)+pair[8:]
    sp = bytearray(256)
    for off,v in [(0x14,row[9:10]),(0x15,row[54:55]),(0x18,le(asset)),
                  (0x30,le(lots)),(0x40,row[24:32]),(0x50,pair[:8]),
                  (0xd8,le(int.from_bytes(pair[1:],'little') >> 56))]:
        sp[off:off+len(v)] = v
    regs = dict(rax=le(int(step <= int.from_bytes(sp[64:72],'little'))),
                r14=le(price),r13b=bytes([row[53]^1]),bpl=row[36:37])
    out = bytearray(scratch)
    moves(0x517bf27,0x517bf7c,regs,dict(rbx=out,rsp=sp,r15=row[37:]),change)
    dest = bytearray(72)
    moves(0x59318d6,0x5931903,{},dict(rcx=out[8:],r13=dest))
    assert dest == out[8:80]
    return out

rng = random.Random(3915)
inputs, expected = bytearray(), bytearray()
for kind,buy,reduce,present,lots in itertools.product(range(3),range(2),range(2),range(2),[0,1,2**32]):
    r = bytearray(rng.randbytes(56))
    r[9],r[53],r[54],r[36] = kind,buy,reduce,present
    if kind == 2:
        r[0] = 3
    else:
        r[8] &= 1
    r[24:32] = le(lots*100)
    args = (10002,1234,lots,100,4321)
    scratch = rng.randbytes(112)
    inputs += struct.pack('<5Q',*args)+r+scratch
    expected += trace(r,scratch,*args)
actual = subprocess.check_output([sys.argv[1]],input=inputs)
assert actual == expected
changes = [va for va,i in code.items() if 0x517bf27 <= va < 0x517bf77
           and i.operands[0].type == X86_OP_MEM]
for va in changes:
    assert trace(r,scratch,*args,change=va) != actual[-112:]
assert len(changes) == 11
print(dict(images=len(actual)//112,bytes=len(actual),store_mutations=len(changes),
           sha256=hashlib.sha256(actual).hexdigest()))
