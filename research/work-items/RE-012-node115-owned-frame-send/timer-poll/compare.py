"""Compare timer slot detachment and reclassification against static operands."""
from pathlib import Path
import sys, hashlib, json, subprocess
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, md, data, digest
code=body(0x5cf6510,0x5cf6876)
caller=body(0x5ceaa20,0x5cead37)
assert caller[0x5ceaa76].operands[0].imm==min(code)
assert code[0x5cf657f].operands[0].imm==0x5cf6390
for i in [caller[0x5ceaa76],*code.values()]:
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
for pc,op in [(0x5cf6597,'ja'),(0x5cf6654,'jae'),(0x5cf665d,'ja'),(0x5cf665f,'lock cmpxchg'),(0x5cf66c2,'bsr'),(0x5cf6779,'ja')]:
    assert code[pc].mnemonic==op
rows=[list(map(int,l.split('pollrow ')[1].split())) for l in
      (here/'tests.log').read_text(encoding="utf-8").splitlines() if 'pollrow ' in l]
assert len(rows)==1152
def score(c):
    def imm(pc):
        return c[pc].operands[-1].imm
    def expected(t):
        if t<64 or (t==64 and c[0x5cf665d].mnemonic=='ja'):
            return [6,0,imm(0x5cf6553)%2**64,imm(0x5cf6667)%2**64]
        bits=min((t^64)|imm(0x5cf66b7),imm(0x5cf655a))
        index=(bits.bit_length()-1)^imm(0x5cf66c6)
        level=index*imm(0x5cf66ca)>>imm(0x5cf66cd)
        return [level,(t>>(level*imm(0x5cf66e8)))&imm(0x5cf670d),t,t]
    return sum(expected(t)==out for t,*out in rows)
print('matches',score(code),len(rows),'unique',len(set(r[0] for r in rows)))
assert score(code)==len(rows)
for pc in (0x5cf665d,0x5cf6553,0x5cf6667,0x5cf66ca,0x5cf66cd,0x5cf66e8,0x5cf670d):
    b=bytearray(code[pc].bytes)
    if pc==0x5cf665d:
        b[0]=0x73
    else:
        b[code[pc].imm_offset]^=1
    i,=md.disasm(b,pc)
    count=score({**code,pc:i})
    print('mutated',hex(pc),b.hex(),'matches',count)
    assert count<len(rows)
def sha(b):
    return hashlib.sha256(b).hexdigest()
if len(sys.argv)>1:
    outputs=[]
    for directory in sys.argv[1:]:
        obj,=Path(directory).glob('release/deps/node115_owned_frame_send-*.o')
        section,=[s.split()[1] for s in subprocess.check_output(['objdump','-h',obj],text=True).splitlines()
                  if '.text.' in s and 'poll_due' in s]
        raw=subprocess.check_output(['objcopy','-O','binary','--only-section='+section,obj,'/dev/stdout'])
        outputs.append(raw)
        reloc=subprocess.check_output(['objdump','-r','-j',section,obj],text=True).splitlines()[3:]
        print(section,len(raw),sha(raw),("\n".join(reloc)).rstrip(),sep='\n')
    assert len(outputs)==2 and outputs[0]==outputs[1]
    (here/'compiler.hex').write_text(raw.hex()+'\n', encoding="utf-8")
    results=[]
    for name,code in [('TimerQueue poll_due',code)]:
        target=b''.join(i.bytes for i in code.values())
        assert len(target)!=len(raw)
        results.append(dict(label=name,va=hex(min(code)),size=len(target),target_sha256=sha(target),
           elf_sha256=digest,dependency='Tokio',source_sha256=sha(Path('src/node115-owned-frame-send/lib.rs').read_bytes()),
           candidate=section,offset=0,compiler_size=len(raw),compiler_sha256=sha(raw),
           raw_equal=raw==target,status='different extent and ABI, combined semantics only',registration=False))
    (here/'result.json').write_text(json.dumps(results,indent=2)+'\n', encoding="utf-8")
