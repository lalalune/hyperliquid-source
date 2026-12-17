import capstone as cs
from pathlib import Path
import sys

binary = Path(sys.argv[1]).read_bytes()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("capstone", cs.__version__)
ins = {}
for a,b in [(0x2c46300,0x2c4630d),(0x2c469f2,0x2c46a25),(0x2c46bb4,0x2c46d43),
            (0x4469de0,0x4469efe),(0x446a1c9,0x446a1cd),(0x446a3a0,0x446a6dc),
            (0x2bc17c0,0x2bc1a62)]:
    for i in md.disasm(binary[a-4096:b-4096],a):
        ins[i.address] = i
        if a!=0x2bc17c0 or 'r14' in i.op_str or i.mnemonic=='call':
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size == b

def disp(va):
    return ins[va].disp

def imm(va):
    return ins[va].operands[-1].imm

base = disp(0x446a6bf)
assert ins[0x446a40a].mnemonic=='jne' and imm(0x446a40a)==0x446a50f
assert (imm(0x446a52c).to_bytes(8,'little')+imm(0x446a539).to_bytes(2,'little'))==b'unexpected'
assert imm(0x4469e87)==0xf0
assert imm(0x446a442)==0x446a493 and ins[0x446a442].mnemonic=='je'
assert disp(0x446a438)==disp(0x4469ebd)==disp(0x446a65f)
assert disp(0x446a5c5)-base==disp(0x2bc18d0)
assert disp(0x446a664)-base==disp(0x2bc197a)
assert disp(0x446a583)-base==disp(0x2bc1984)
assert disp(0x446a66b)-base==disp(0x2bc19fc) and imm(0x446a66b)==0
assert disp(0x446a63c)-base==disp(0x2bc1a3b) and imm(0x446a63c)==0
assert disp(0x446a5ad)-base==imm(0x2bc1a50)
assert imm(0x446a46c)==9
assert disp(0x446a60d)-base==disp(0x2bc1807)
assert disp(0x446a634)-base==disp(0x2bc186c)

def address(b):
    return b'\xd9\x2a0x'+b.hex().encode()

def rows(invert=False, wrong_key=False, wrong_owner=False):
    for seed in range(256):
        owner=bytes((seed+i)%256 for i in range(20))
        for updater in (None,owner,bytes(20),bytes(x^255 for x in owner)):
            arg=bytearray(0x81)
            pos=disp(0x4469eb8)
            arg[pos]=int(updater is not None)
            if updater is not None:
                arg[pos+1:pos+21]=updater
            arg[disp(0x4469e12):disp(0x4469e12)+20]=owner
            for n in (0,1,2,1999):
                if (n!=1)^invert:
                    yield "length"
                    continue
                schema=bytearray(0xc0)
                for addr,source,size in [(0x446a5c5,disp(0x4469e12),16),(0x446a658,disp(0x4469e9a),4),
                                         (0x446a664,pos,1),(0x446a583,imm(0x446a1c9),16),
                                         (0x446a577,imm(0x446a1c9)+disp(0x446a573),4)]:
                    dst=disp(addr)-base
                    schema[dst:dst+size]=arg[source:source+size]
                off=disp(0x2bc18d0)+wrong_owner
                result=b'\x97\xa3xyz\xa3\xc3\xa9x'+address(schema[off:off+20])
                off=disp(0x2bc1984)
                result+=address(schema[off:off+20]) if schema[disp(0x2bc197a)]==1 else b'\xc0'
                result+=b'\xc0\x90'
                if arg[pos]&imm(0x446a438):
                    key=b'\xadregisterAsset' if wrong_key else b'\xa9setOracle'
                    off=imm(0x446a1c9)
                    result+=b'\x91\x92'+key+b'\x91'+address(arg[off:off+20])
                else:
                    result+=b'\x90'
                yield '1 1 '+result.hex()
actual=Path(sys.argv[2]).read_text().splitlines()
assert actual==list(rows())
for name in ['invert','wrong_key','wrong_owner']:
    delta=sum(a!=b for a,b in zip(actual,rows(**{name:True})))
    assert delta
    print(name,delta)
print('schema projection matched',len(actual))
