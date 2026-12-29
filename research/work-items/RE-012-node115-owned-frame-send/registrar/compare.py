"""#115 register interleavings, caller slot and Rust compiler section."""
from pathlib import Path
import sys, hashlib, json, subprocess
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, md, digest, rel
code=body(0x5ce91b0,0x5ce94b1)
poll=body(0x5cf2d30,0x5cf2fef)
fire=body(0x5ceaa20,0x5cead37)
pc=0x5cf2e94
slot=pc+poll[pc].size+poll[pc].disp
row,=[r for r in rel if r.startswith(f'{slot:016x} ')]
print(row)
assert row.split()[-2:]==['R_X86_64_RELATIVE','5ce91b0']
assert poll[0x5cf2e90].disp==64
for i in [poll[pc-4],poll[pc],fire[0x5ceaa95],fire[0x5ceaab3],*code.values()]:
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
for p in [0x5ce91c5,0x5ce91fb,0x5ce9489]:
    assert code[p].mnemonic=='lock cmpxchg' and code[p].disp==16
assert code[0x5ce923e].mnemonic=='xchg' and code[0x5ce923e].disp==16
assert code[0x5ce94a3].operands[0].imm==0x5ce9235
rows=[list(map(int,l.split('regrow ')[1].split())) for l in (here/'tests.log').read_text(encoding="utf-8").splitlines() if 'regrow ' in l]
assert len(rows)==64 and len({tuple(r[:3]) for r in rows})==32
def score(c):
    def imm(p):
        return c[p].operands[-1].imm
    def taken(p,eq):
        return eq if c[p].mnemonic=='je' else not eq
    def event(p,old):
        return {0:1,8:2 if old else 3,16:4,24:5}.get(c[p].disp,9)
    def predict(state,old,mode):
        if taken(0x5ce91cf,state==imm(0x5ce91cb)):
            return [0,state,old,7,event(0x5ce9219,False)]
        if taken(0x5ce91d4,state==0):
            return [0,state,old,7,0]
        log=event(0x5ce91e4,False)
        interlock=imm(0x5ce91be)
        tick=7
        if mode&1:
            interlock |= fire[0x5ceaab3].operands[-1].imm
            tick=fire[0x5ceaa95].operands[-1].imm%(1<<64)
        failed=mode>>1
        if failed:
            deferred=not taken(0x5ce948f,interlock==imm(0x5ce9484))
        else:
            deferred=taken(0x5ce9201,interlock==imm(0x5ce91f6))
        if deferred:
            if old:
                log=log*10+event(0x5ce924e,True)
            if not failed:
                log=log*10+event(0x5ce925b,False)
            saved=0
        else:
            if old and not failed:
                log=log*10+event(0x5ce920b,True)
            saved=old if failed else 2
        return [failed,0,saved,tick,log]
    return sum(predict(a,b,d)==out for a,b,d,*out in rows)
print('matches',score(code),len(rows))
assert score(code)==len(rows)
for p in (0x5ce91cb,0x5ce9201,0x5ce948f,0x5ce920b,0x5ce9219,0x5ce924e,0x5ce925b):
    i=code[p]
    b=bytearray(i.bytes)
    if i.mnemonic.startswith('j'):
        b[0]^=1
    elif i.mnemonic=='call':
        b[i.disp_offset]^=8
    else:
        b[i.imm_offset]^=1
    m,=md.disasm(b,p)
    n=score({**code,p:m})
    print('mutated',hex(p),b.hex(),'matches',n)
    assert n<len(rows)
def sha(b):
    return hashlib.sha256(b).hexdigest()
if len(sys.argv)>1:
    outputs=[]
    for directory in sys.argv[1:]:
        obj,=Path(directory).glob('release/deps/node115_owned_frame_send-*.o')
        section,=[s.split()[1] for s in subprocess.check_output(['objdump','-h',obj],text=True).splitlines()
                  if '.text.' in s and 'register' in s]
        raw=subprocess.check_output(['objcopy','-O','binary','--only-section='+section,obj,'/dev/stdout'])
        outputs.append(raw)
        reloc=subprocess.check_output(['objdump','-r','-j',section,obj],text=True).splitlines()[3:]
        print(section,len(raw),sha(raw),("\n".join(reloc)).rstrip(),sep='\n')
    assert len(outputs)==2 and outputs[0]==outputs[1]
    (here/'compiler.hex').write_text(raw.hex()+'\n', encoding="utf-8")
    results=[]
    for name,code in [('register',code)]:
        target=b''.join(i.bytes for i in code.values())
        assert len(target)!=len(raw)
        results.append(dict(label=name,va=hex(min(code)),size=len(target),target_sha256=sha(target),
           elf_sha256=digest,dependency='Tokio',source_sha256=sha(Path('src/node115-owned-frame-send/lib.rs').read_bytes()),
           candidate=section,offset=0,compiler_size=len(raw),compiler_sha256=sha(raw),
           raw_equal=raw==target,status='different extent and ABI, combined semantics only',registration=False))
    (here/'result.json').write_text(json.dumps(results,indent=2)+'\n', encoding="utf-8")
