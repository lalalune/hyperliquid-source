"""Static wheel rotation, checked additions and caller dispatch."""
from pathlib import Path
import sys, hashlib, json, subprocess
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, md, data, digest

wheel=body(0x5cf6390,0x5cf647d)
level=body(0x5ce2a80,0x5ce2cb6)
caller=body(0x5cfdd00,0x5cfe0e9)
assert caller[0x5cfdd56].operands[0].imm==min(wheel)
for i in [caller[0x5cfdd56],*wheel.values(),*level.values()]:
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
calls=[i for i in wheel.values() if i.mnemonic=='call' and i.op_str.startswith('0x')]
assert len(calls)==6 and all(i.operands[0].imm==min(level) for i in calls)
assert [wheel[x].disp for x in [0x5cf63e1,0x5cf63f8,0x5cf640f,0x5cf6426]]==[1040*n for n in range(1,5)]
assert wheel[0x5cf643d].operands[-1].imm==5*1040
assert [wheel[x].disp for x in (0x5cf6398,0x5cf639f,0x5cf63bc)]==[16,8,24]
assert wheel[0x5cf63c1].operands[0].imm==0x5cf6464
i=wheel[0x5cf6464]
addr=i.address+i.size+i.disp
msg=data[addr:addr+wheel[0x5cf6472].operands[1].imm]
print(hex(addr),msg)
assert msg==b'assertion failed: self.tail.is_none()'
for pc,op in [(0x5ce2b2d,'ror'),(0x5ce2b30,'tzcnt'),(0x5ce2b38,'jb'),(0x5ce2c25,'ja'),(0x5ce2c2a,'jb')]:
    assert level[pc].mnemonic==op
rows=[list(map(int,l.split('wheelrow ')[1].split())) for l in
      (here/'tests.log').read_text().splitlines() if 'wheelrow ' in l]
assert len(rows)==864
def score(c):
    def imm(pc):
        return c[pc].operands[-1].imm
    def expected(n,t,bits):
        if not bits:
            return [-1,-1,0]
        width=imm(0x5ce2aaa) if n&1 else imm(0x5ce2a9b)
        if n&2:
            width <<= imm(0x5ce2aba)
        if n&4:
            width <<= imm(0x5ce2acd)
        q=t//width
        shift=q%64
        mask=(1<<64)-1
        rotated=((bits>>shift)|(bits<<(64-shift)))&mask
        total=q+(rotated&-rotated).bit_length()-1
        if total>mask:
            return [-2,-2,0]
        slot=total&imm(0x5ce2c09 if n else 0x5ce2c50)
        period=width<<imm(0x5ce2c05) if n else imm(0x5ce2c45)
        tick=(t&-period)+slot*width
        if tick<t or (tick==t and c[0x5ce2c25].mnemonic=='ja'):
            tick+=period
        return [-3,-3,0] if tick>mask else [n,slot,tick]
    return sum(expected(n,t,b)==out for n,t,b,*out in rows)
print('matches',score(level),len(rows),'unique',len(set(tuple(r[:3]) for r in rows)))
assert score(level)==len(rows)
for pc in (0x5ce2aaa,0x5ce2aba,0x5ce2acd,0x5ce2c09,0x5ce2c05,0x5ce2c25,0x5ce2c45):
    b=bytearray(level[pc].bytes)
    if pc==0x5ce2c25:
        b[0]=0x73 # jae
    else:
        b[level[pc].imm_offset]^=1
    i,=md.disasm(b,pc)
    count=score({**level,pc:i})
    print('mutated',hex(pc),b.hex(),'matches',count)
    assert count<len(rows)

def sha(b):
    return hashlib.sha256(b).hexdigest()
if len(sys.argv)>1:
    outputs=[]
    for directory in sys.argv[1:]:
        obj,=Path(directory).glob('release/deps/node115_owned_frame_send-*.o')
        section,=[s.split()[1] for s in subprocess.check_output(['objdump','-h',obj],text=True).splitlines()
                  if '.text.' in s and 'next_expiration' in s]
        raw=subprocess.check_output(['objcopy','-O','binary','--only-section='+section,obj,'/dev/stdout'])
        outputs.append(raw)
        reloc=subprocess.check_output(['objdump','-r','-j',section,obj],text=True).splitlines()[3:]
        print(section,len(raw),sha(raw),("\n".join(reloc)).rstrip(),sep='\n')
    assert len(outputs)==2 and outputs[0]==outputs[1]
    (here/'compiler.hex').write_text(raw.hex()+'\n')
    results=[]
    for name,code in [('Wheel',wheel),('Level',level)]:
        target=b''.join(i.bytes for i in code.values())
        assert len(target)!=len(raw)
        results.append(dict(label=name,va=hex(min(code)),size=len(target),target_sha256=sha(target),
           elf_sha256=digest,dependency='Tokio',source_sha256=sha(Path('src/node115-owned-frame-send/lib.rs').read_bytes()),
           candidate=section,offset=0,compiler_size=len(raw),compiler_sha256=sha(raw),
           raw_equal=raw==target,status='different extent and ABI, combined semantics only',registration=False))
    (here/'result.json').write_text(json.dumps(results,indent=2)+'\n')
