"""Recover the wire oracle from the selected limits writer and its field helper."""
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess
import sys

support = runpy.run_path(str(Path(__file__).parent.parent/'metadata-dispatch/check.py'))
image, ends = support['load']()
parent = support['body'](image, ends, 0x2bc1e40, 0x2bc2297)
limits = support['compare'](image, ends, 0x2bc0db0)
helper = support['body'](image, ends, 0x2cea770, 0x2cea7f5)


def instruction(rows, address, expected):
    i = rows[address]
    assert i.mnemonic+' '+i.op_str == expected, hex(address)


def recover():
    instruction(parent, 0x2bc1e51, 'mov r14, rsi')
    instruction(parent, 0x2bc1e65, 'cmp qword ptr [rsi], r13')
    instruction(parent, 0x2bc1e68, 'jne 0x2bc1eda')
    k = parent[0x2bc20ca]
    assert image.get(k.address+k.size+k.disp,6) == b'limits'
    instruction(parent, 0x2bc20d1, 'mov edx, 6')
    instruction(limits, 0x2bc0dd0, 'cmp byte ptr [rdx + 0xb], 0')
    instruction(limits, 0x2bc0dd4, 'je 0x2bc0e08')
    instruction(parent, 0x2bc20e8, 'lea rsi, [r14 + 0xf8]')
    instruction(parent, 0x2bc20f7, 'call 0x2bc0db0')
    instruction(limits, 0x2bc0dc0, 'mov r15, rsi')
    for a, call in [(0x2bc0dde,0x25e7670), (0x2bc0e10,0x25e7940)]:
        instruction(limits, a, 'mov edx, 6')
        instruction(limits, a+5, f'call {call:#x}')
    for a, text in {
        0x2cea77b:'mov r14, r8', 0x2cea78b:'cmp byte ptr [rsi + 0xb], 0',
        0x2cea78f:'je 0x2cea7ab', 0x2cea79d:'call 0x25e8750',
        0x2cea7b0:'mov rdx, r14', 0x2cea7b3:'call 0x25e9c70',
    }.items():
        instruction(helper,a,text)
    fields = []
    for n,(load,key,call) in enumerate([
        (0x2bc0e25,0x2bc0e30,0x2bc0e59), (0x2bc0e6d,0x2bc0e78,0x2bc0ea1),
        (0x2bc0eb5,0x2bc0ec0,0x2bc0ee9), (0x2bc0efd,0x2bc0f08,0x2bc0f31),
        (0x2bc0f62,0x2bc0f48,0x2bc0f6d), (0x2bc0f7d,0x2bc0f81,0x2bc0f95),
    ]):
        i = limits[load]
        assert i.mnemonic=='mov' and i.operands[1].size==8
        assert i.reg_name(i.operands[1].mem.base)=='r15'
        assert i.op_str.split(',')[0] == ('r12' if n<4 else ('rdx' if n==4 else 'r8'))
        if n<4:
            instruction(limits,call-3,'mov rdx, r12')
        if n<5:
            instruction(limits,key-7,'cmp byte ptr [r14 + 0xb], 1')
            instruction(limits,key+15,'call 0x25e8750')
        target = 0x25e9c70 if n<5 else 0x2cea770
        instruction(limits,call,f'call {target:#x}')
        k = limits[key]
        assert k.mnemonic=='lea' and 'rip' in k.op_str
        length = limits[key+7 if n<5 else 0x2bc0f8d]
        assert length.mnemonic=='mov' and length.op_str.startswith('edx' if n<5 else 'ecx')
        name = image.get(key+k.size+k.disp,length.operands[1].imm)
        fields.append((parent[0x2bc20e8].disp+i.disp,name))
    return fields


def uint(n):
    if n < 128:
        return bytes([n])
    width = next(w for w in (1,2,4,8) if n.bit_length() <= 8*w)
    return bytes([0xcc+width.bit_length()-1])+n.to_bytes(width,'big')


def expected(row, fields, keyed):
    wire = bytearray([len(fields)+(0x80 if keyed else 0x90)])
    for offset,key in fields:
        if keyed:
            wire.extend(bytes([0xa0+len(key)]) if len(key)<32 else bytes([0xd9,len(key)]))
            wire.extend(key)
        wire.extend(uint(struct.unpack_from('<Q',row,offset)[0]))
    return wire.hex()


fields = recover()
for offset,key in fields:
    print(hex(offset),key.hex(),key.decode())
values = [0,1,127,128,255,256,65535,65536,2**32-1,2**32,2**63,2**64-1]
cases = [[v]*6 for v in values]
for slot in range(6):
    for v in values:
        case = list(range(21,27))
        case[slot] = v
        cases.append(case)
rows = [bytes(0xf8)+struct.pack('<6Q',*case) for case in cases]
result = subprocess.run([sys.argv[1]],input=b''.join(rows),stdout=subprocess.PIPE,check=True)
actual = result.stdout.decode().splitlines()
assert len(actual)==2*len(rows)
for n,row in enumerate(rows):
    for mode in (0,1):
        assert actual[2*n+mode]==expected(row,fields,mode), (n,mode)
print(len(actual),'wire outputs passed, stdout SHA256',hashlib.sha256(result.stdout).hexdigest())
for label,mutant in [
    ('native order',sorted(fields)), ('omit helper',fields[:-1]),
    ('short long key',fields[:3]+[(fields[3][0],fields[3][1][:-1])]+fields[4:]),
    ('shift base',[(a-8,k) for a,k in fields]),
]:
    rejected = sum(actual[2*n+m]!=expected(row,mutant,m)
                   for n,row in enumerate(rows) for m in (0,1))
    assert rejected>0
    print(label,'mismatches',rejected)
