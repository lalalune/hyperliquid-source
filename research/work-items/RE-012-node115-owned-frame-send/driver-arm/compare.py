from pathlib import Path
import sys, hashlib, json, subprocess
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, md, data, digest, rel
code=body(0x5cea7c0,0x5ceaa17)
lazy=body(0x5cead40,0x5ceae75)
poll=body(0x5cf2d30,0x5cf2fef)
insert=body(0x5cf6880,0x5cf69bf)
unpark=body(0x5ce09a0,0x5ce0aa2)
for i,callee in [(poll[0x5cf2e46],lazy),(lazy[0x5ceae3e],code),
                 (code[0x5cea8d0],insert),(code[0x5cea97d],unpark)]:
    assert i.operands[0].imm==min(callee)
assert lazy[0x5ceae2b].disp+code[0x5cea881].disp==poll[0x5cf2e80].disp==128
assert [code[x].disp for x in (0x5cea8c1,0x5cea8c5,0x5cea96e,0x5cea933)]==[24,16,40,8]
for i in [*(i for a,i in poll.items() if 0x5cf2e06<=a<=0x5cf2e94),
          *(i for a,i in lazy.items() if 0x5ceae19<=a<=0x5ceae3e),
          *code.values(),insert[0x5cf689f],*unpark.values()]:
    print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
rows=[list(map(int,l.split('armrow ')[1].split())) for l in (here/'tests.log').read_text(encoding="utf-8").splitlines() if 'armrow ' in l]
assert len(rows)==192 and len({tuple(r[:5]) for r in rows})==96
def score(c):
    def word(p):
        return c[p].operands[-1].imm%(1<<64)
    def eq(p,condition):
        return condition==(c[p].mnemonic=='je')
    def predict(cache,tick,stop,state,busy):
        normal=eq(0x5cea887,stop==0)
        if normal:
            elapsed=(tick<=63)==(c[0x5cf689f].mnemonic=='jbe')
            if eq(0x5cea8dc,int(elapsed)==word(0x5cea8d8)):
                skip=(((cache-1)%(1<<64))<tick)==(c[0x5cea978].mnemonic=='jb')
                return [0,tick,tick,7,busy,1,0,int(not skip)]
        elif eq(0x5cea891,state==word(0x5cea88d)):
            return [1,9,state,7,busy,1,0,0]
        status,done,flag=(0x5cea8ec,0x5cea8f1,0x5cea903) if normal else (0x5cea897,0x5cea89c,0x5cea8b3)
        take=eq(0x5cea912,busy==0)
        return [1,tick if normal else 9,word(done),word(status),
                0 if take else busy|word(flag),int(not take),int(take),0]
    return sum(predict(*r[:5])==r[5:] for r in rows)
ops={**code,**insert}
print('matches',score(ops),len(rows))
assert score(ops)==len(rows)
for p in (0x5cea887,0x5cea891,0x5cea897,0x5cea8b3,0x5cf689f,0x5cea8dc,0x5cea8ec,0x5cea8f1,0x5cea912,0x5cea978):
    i=ops[p]
    b=bytearray(i.bytes)
    b[int(b[0]==15) if i.mnemonic.startswith('j') else i.imm_offset]^=2 if p==0x5cea8b3 else 1
    m,=md.disasm(b,p)
    n=score({**ops,p:m})
    print('mutated',hex(p),b.hex(),'matches',n)
    assert n<len(rows)
def sha(b):
    return hashlib.sha256(b).hexdigest()
if len(sys.argv)>1:
    outputs=[]
    for directory in sys.argv[1:]:
        obj,=Path(directory).glob('release/deps/node115_owned_frame_send-*.o')
        section,=[s.split()[1] for s in subprocess.check_output(['objdump','-h',obj],text=True).splitlines()
                  if '.text.' in s and 'arm_timer' in s]
        raw=subprocess.check_output(['objcopy','-O','binary','--only-section='+section,obj,'/dev/stdout'])
        outputs.append(raw)
        reloc=subprocess.check_output(['objdump','-r','-j',section,obj],text=True).splitlines()[3:]
        print(section,len(raw),sha(raw),("\n".join(reloc)).rstrip(),sep='\n')
    assert len(outputs)==2 and outputs[0]==outputs[1]
    (here/'compiler.hex').write_text(raw.hex()+'\n', encoding="utf-8")
    results=[]
    for name,code in [('arm_timer',code)]:
        target=b''.join(i.bytes for i in code.values())
        assert len(target)!=len(raw)
        results.append(dict(label=name,va=hex(min(code)),size=len(target),target_sha256=sha(target),
           elf_sha256=digest,dependency='Tokio',source_sha256=sha(Path('src/node115-owned-frame-send/lib.rs').read_bytes()),
           candidate=section,offset=0,compiler_size=len(raw),compiler_sha256=sha(raw),
           raw_equal=raw==target,status='detached entries, different extent and ABI',registration=False))
    (here/'result.json').write_text(json.dumps(results,indent=2)+'\n', encoding="utf-8")
