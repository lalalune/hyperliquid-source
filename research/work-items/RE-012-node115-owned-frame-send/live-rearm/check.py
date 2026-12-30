from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'write-arbitration'))
from check import body, md
arm = body(0x5cea7c0,0x5ceaa17)
remove = body(0x5ce29a0,0x5ce2a76)
assert arm[0x5cea839].operands[0].imm == min(remove)
assert arm[0x5cea7f8].op_str=='0x5cea840'
assert arm[0x5cea99b].disp==32 and arm[0x5cea86e].disp==24
assert remove[0x5ce2a31].mnemonic=='xor' and remove[0x5ce2a31].disp==1032
ops={**remove,**arm}
for a,i in ops.items():
    if a<=0x5cea881 or 0x5cea998<=a<=0x5cea99f:
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
rows=[list(map(int,l.split('moverow ')[1].split())) for l in (here/'tests.log').read_text(encoding="utf-8").splitlines() if 'moverow ' in l]
assert len(rows)==64 and len(set(map(tuple,rows)))==32
def score(code):
    def imm(a):
        return code[a].operands[-1].imm
    n=0
    for now,old,level,slot,count,index,left,first,occupied in rows:
        x=min((now^old)|imm(0x5cea7fe),imm(0x5cea802))
        bsr=x.bit_length()-1
        selected=((bsr^imm(0x5cea817))*imm(0x5cea81b))>>imm(0x5cea81e)
        offset=(old>>(selected*imm(0x5ce29a5)))&imm(0x5ce29c6)
        fifo=list(range(1,count+1))
        moved=fifo.pop(index)
        still_due_later=int(bool(fifo))
        # 63 -> 64 reinserts at the back of the same coarse slot.
        new_level=((now^(now+1)).bit_length()-1)//6
        if (new_level,((now+1)>>(6*new_level))&63)==(selected,offset):
            fifo.append(moved)
        n+=([selected,offset,int('0'+''.join(map(str,fifo))),moved,still_due_later]
             ==[level,slot,left,first,occupied])
    return n
print('matches',score(ops),len(rows))
assert score(ops)==len(rows)
for a,bit in [(0x5cea81b,1),(0x5cea81e,1),(0x5ce29a5,1),(0x5ce29c6,32)]:
    i=ops[a]
    changed=bytearray(i.bytes)
    changed[i.imm_offset]^=bit
    m,=md.disasm(changed,a)
    n=score({**ops,a:m})
    print('mutation',hex(a),changed.hex(),n)
    assert n<len(rows)
