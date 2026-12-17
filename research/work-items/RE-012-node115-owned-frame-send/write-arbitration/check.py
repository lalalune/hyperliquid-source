"""Inspect only static ELF records. Run from repository root, without -O."""
import hashlib, pathlib, subprocess, sys
import capstone as cs

elf = pathlib.Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, sys.version, cs.__version__)
print(subprocess.check_output(['readelf','--version'], text=True).splitlines()[0])
frames = subprocess.check_output(['readelf','-wf',elf],text=True).splitlines()
rel = subprocess.check_output(['readelf','-rW',elf],text=True).splitlines()
row, = [r for r in rel if r.startswith("00000000064e1358 ")]
assert row.split()[-2:] == ['R_X86_64_RELATIVE','5ce94c0']
print(row)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
def body(a,b):
    fde, = [r for r in frames if 'FDE cie=' in r and f'pc={a:016x}..{b:016x}' in r]
    print(fde)
    raw = data[a-4096:b-4096]
    print(hex(a),len(raw),hashlib.sha256(raw).hexdigest())
    result = {i.address:i for i in md.disasm(raw,a)}
    assert sum(i.size for i in result.values()) == b-a
    return result

if __name__ == '__main__':
    ins = body(0x5ab5be0,0x5ab6cdc)
    body(0x5ce94c0,0x5ce95b7)
    for pc,i in ins.items():
        if 0x5ab67d0<=pc<0x5ab69f8 or 0x5ab6ae5<=pc<0x5ab6b24:
            print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
    call = ins[0x5ab689a]
    assert call.mnemonic=='call' and call.address+call.size+call.disp==0x64e1358
    for pc,op in {
        0x5ab67d3:'je 0x5ab685e',0x5ab67ec:'call 0x5cdfc90',0x5ab6837:'jne 0x5ab67d0',
        0x5ab683e:'cmp rax, 2',0x5ab6842:'jne 0x5ab6851',0x5ab6849:'mov r15d, 1',
        0x5ab6874:'xor r15d, r15d',0x5ab6883:'cmp r15, 1',0x5ab6887:'jne 0x5ab68d6',
        0x5ab68a0:'test al, al',0x5ab68a2:'je 0x5ab68d6',0x5ab68ac:'mov r14d, 2',
        0x5ab690d:'call 0x5a52490',0x5ab6916:'je 0x5ab6971',0x5ab6969:'mov r14d, 1',
        0x5ab69bc:'xor r14d, r14d',0x5ab69d5:'je 0x5ab68c5',0x5ab69e9:'jne 0x5ab6af1',
        0x5ab69f2:'jne 0x5ab6af1',
    }.items():
        i = ins[pc]
        assert i.mnemonic+' '+i.op_str == op, (hex(pc),i.op_str)
        if i.mnemonic in ('je','jne'):
            raw = bytearray(i.bytes)
            raw[int(raw[0]==15)] ^= 1
            changed = next(md.disasm(raw,pc))
            assert changed.mnemonic+' '+changed.op_str != op
            print('rejected inverted branch',hex(pc),changed.mnemonic)
