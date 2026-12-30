from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'write-arbitration'))
from check import body,md,rel
write=body(0x5ab5be0,0x5ab6cdc)
cleanup=body(0x5a47700,0x5a4778d)
release=body(0x5a52490,0x5a52518)
clear=body(0x5ceafd0,0x5ceb1a4)
remove=body(0x5ce29a0,0x5ce2a76)
for i in [write[0x5ab690d],cleanup[0x5a47750],*release.values(),*clear.values()]:
    print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
for i in write[0x5ab690d],cleanup[0x5a47750]:
    assert i.mnemonic=='call' and i.operands[0].imm==min(release)
assert release[0x5a52494].operands[1].imm==2 and release[0x5a52497].op_str=='0x5a524e2'
i=release[0x5a5249c]
assert i.mnemonic=='call'
got=i.address+i.size+i.disp
row,=[r for r in rel if r.startswith(f'{got:016x} ')]
print(row)
assert row.split()[-2:]==['R_X86_64_RELATIVE',f'{min(clear):x}']
assert clear[0x5ceb06e].operands[0].imm==min(remove)
assert clear[0x5ceb030].op_str=='0x5ceb075'
assert clear[0x5ceb106].mnemonic=='lock cmpxchg'
assert [clear[a].disp for a in [0x5ceb016,0x5ceb028,0x5ceb0bb,0x5ceb0c0,0x5ceb0d7,0x5ceb0ec]]==[40,32,72,40,64,48]
rows=[list(map(int,l.split('cancelrow ')[1].split())) for l in (here/'tests.log').read_text(encoding="utf-8").splitlines() if 'cancelrow ' in l]
assert len(rows)==32 and len({tuple(r[:3]) for r in rows})==16
def score(code):
    def imm(a):
        return code[a].operands[-1].imm%(1<<64)
    def predict(pending,busy,armed):
        take=(busy==0)==(code[0x5ceb0e2].mnemonic=='jne')
        drop=take and armed and code[0x5ceb0ff].disp==24
        return [imm(0x5ceb02c) if pending else 65,imm(0x5ceb0c0),imm(0x5ceb0bb),
                0 if take else busy|imm(0x5ceb0d3),int(armed and not take),int(drop)]
    return sum(predict(*r[:3])==r[3:] for r in rows)
print('matches',score(clear),len(rows))
assert score(clear)==len(rows)
for a in [0x5ceb02c,0x5ceb0c0,0x5ceb0bb,0x5ceb0d3,0x5ceb0e2,0x5ceb0ff]:
    i=clear[a]
    raw=bytearray(i.bytes)
    if i.mnemonic=='call':
        raw[i.disp_offset]^=16
    elif i.mnemonic=='jne':
        raw[0]^=1
    else:
        raw[i.imm_offset]^=2
    m,=md.disasm(raw,a)
    count=score({**clear,a:m})
    print('mutation',hex(a),raw.hex(),count)
    assert count<len(rows)
