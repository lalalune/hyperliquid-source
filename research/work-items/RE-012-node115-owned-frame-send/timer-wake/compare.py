"""Compare wake extraction, FIFO dispatch and deadline visibility."""
from pathlib import Path
import sys, hashlib, json, subprocess
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, md, data, digest
code=body(0x5ceaa20,0x5cead37)
park=body(0x5cfdd00,0x5cfe0e9)
assert park[0x5cfe088].operands[0].imm==min(code)
assert code[0x5ceaa76].operands[0].imm==0x5cf6510
assert code[0x5ceaba7].operands[0].imm==0x5cf6390
for i in [park[0x5cfe088],*code.values()]:
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
for pc,op in [(0x5ceaa58,'cmova'),(0x5ceaa8f,'je'),(0x5ceaab7,'lock cmpxchg'),(0x5ceaac2,'jne'),
              (0x5ceaada,'xchg'),(0x5ceab1d,'jb'),(0x5ceab27,'lock cmpxchg'),(0x5ceabca,'lock cmpxchg')]:
    assert code[pc].mnemonic==op
assert [code[p].disp for p in (0x5ceaa91,0x5ceaa95,0x5ceaa9d,0x5ceaac4,0x5ceabc4)]==[56,24,48,32,40]
for pc in (0x5ceab7a,0x5ceac16):
    assert code[pc].mnemonic=='call' and code[pc].disp==8
def rows(key):
    return [list(map(int,l.split(key)[1].split())) for l in (here/'tests.log').read_text(encoding="utf-8").splitlines() if key in l]
batch=rows('batchrow ')
fire=rows('firingrow ')
assert (len(batch),len(fire))==(40,32)
def score(c):
    def imm(pc):
        return c[pc].operands[-1].imm
    def entry(old,has,done):
        if done and c[0x5ceaa8f].mnemonic=='je':
            return [2**64-1,9,old,has,0]
        busy=bool(old) if c[0x5ceaac2].mnemonic=='jne' else not old
        return [imm(0x5ceaa95)%2**64,imm(0x5ceaa91),old|imm(0x5ceaab3) if busy else 0,
                int(has and busy),int(has and not busy)]
    def trace(count,future):
        threshold=imm(0x5ceab19)
        width=next(i+1 for i in range(33) if not (i<threshold if c[0x5ceab1d].mnemonic=='jb' else i>=threshold))
        before=64 if count or future else 0
        after=72 if future else 0
        out=[before,after,66 if before else 63]
        for i in range(count):
            out.extend([i, before if i<count//width*width else after])
        return out
    return (sum(entry(a,b,d)==out for a,b,d,*out in fire),sum(trace(n,f)==out for n,f,*out in batch))
print('matches',score(code),'of',len(fire),len(batch))
assert score(code)==(32,40)
for pc in (0x5ceaa8f,0x5ceaa91,0x5ceaa95,0x5ceaab3,0x5ceaac2,0x5ceab19,0x5ceab1d):
    b=bytearray(code[pc].bytes)
    if pc in (0x5ceaa8f,0x5ceaac2,0x5ceab1d):
        b[int(b[0]==15)]^=1
    else:
        b[code[pc].imm_offset]^=1
    i,=md.disasm(b,pc)
    count=score({**code,pc:i})
    print('mutated',hex(pc),b.hex(),'matches',count)
    assert count!=(32,40)
def sha(b):
    return hashlib.sha256(b).hexdigest()
if len(sys.argv)>1:
    outputs=[]
    for directory in sys.argv[1:]:
        obj,=Path(directory).glob('release/deps/node115_owned_frame_send-*.o')
        section,=[s.split()[1] for s in subprocess.check_output(['objdump','-h',obj],text=True).splitlines()
                  if '.text.' in s and 'process_timers' in s]
        raw=subprocess.check_output(['objcopy','-O','binary','--only-section='+section,obj,'/dev/stdout'])
        outputs.append(raw)
        reloc=subprocess.check_output(['objdump','-r','-j',section,obj],text=True).splitlines()[3:]
        print(section,len(raw),sha(raw),("\n".join(reloc)).rstrip(),sep='\n')
    assert len(outputs)==2 and outputs[0]==outputs[1]
    (here/'compiler.hex').write_text(raw.hex()+'\n', encoding="utf-8")
    results=[]
    for name,code in [('process_timers',code)]:
        target=b''.join(i.bytes for i in code.values())
        assert len(target)!=len(raw)
        results.append(dict(label=name,va=hex(min(code)),size=len(target),target_sha256=sha(target),
           elf_sha256=digest,dependency='Tokio',source_sha256=sha(Path('src/node115-owned-frame-send/lib.rs').read_bytes()),
           candidate=section,offset=0,compiler_size=len(raw),compiler_sha256=sha(raw),
           raw_equal=raw==target,status='different extent and ABI, combined semantics only',registration=False))
    (here/'result.json').write_text(json.dumps(results,indent=2)+'\n', encoding="utf-8")
