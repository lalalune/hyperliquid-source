"""Recover accepted names from linked cmp/je/jne chains and length offsets."""
import capstone as cs
import struct
import sys

print('capstone', cs.__version__)
base = 0x486238
start = 0x17985c0
with open('artifacts/node/115/hl-node', 'rb') as f:
    f.seek(base)
    jumps = list(struct.unpack('<6i', f.read(24)))
    f.seek(start - 0x1000)
    code = f.read(0x515)
if len(sys.argv) > 2:
    code = bytearray(code)
    code[0x1798612 - start] ^= 1
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(code, start)}
terminals = {0x1798637: 5, 0x1798789: 6, 0x1798814: 3,
             0x17988a8: 2, 0x179899e: 7, 0x17989d7: 4}


def walk(pc, prefix, length, loaded=None):
    if pc == 0x1798a16:
        return
    if pc in terminals:
        if not (len(prefix) == length):
            raise AssertionError()
        print(hex(pc), prefix, terminals[pc])
        output.write(bytes([length, terminals[pc]]) + prefix)
        return
    i = ins[pc]
    if i.mnemonic == 'movzx':
        if not (i.op_str.startswith('eax, byte ptr [rsi + ')):
            raise AssertionError()
        loaded = i.operands[1].mem.disp
        i = ins[pc + i.size]
    if not (i.mnemonic == 'cmp'):
        raise AssertionError()
    if i.op_str.startswith('byte ptr [rsi + '):
        loaded = i.operands[0].mem.disp
    else:
        if not (i.op_str.startswith('eax, ')):
            raise AssertionError()
    if not (loaded == len(prefix)):
        raise AssertionError()
    j = ins[i.address + i.size]
    if not (j.mnemonic in ('je', 'jne')):
        raise AssertionError()
    yes, no = j.operands[0].imm, j.address + j.size
    if j.mnemonic == 'jne':
        yes, no = no, yes
    walk(yes, prefix + bytes([i.operands[1].imm]), length)
    walk(no, prefix, length, loaded)


with open(sys.argv[1], 'wb') as output:
    for length, delta in enumerate(jumps, 5):
        print(length, hex(base + delta))
        walk(base + delta, b':', length)
