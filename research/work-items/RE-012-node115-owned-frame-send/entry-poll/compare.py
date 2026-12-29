"""Timed send through initialized entry registration. Static ELF only."""
from pathlib import Path
import sys, hashlib, json, subprocess
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, md, data, digest, rel
code=body(0x5cf2d30,0x5cf2fef)
sender=body(0x5ab5be0,0x5ab6cdc)
wrapper=body(0x5ce94c0,0x5ce95b7)
reg=body(0x5ce91b0,0x5ce94b1)
fire=body(0x5ceaa20,0x5cead37)
def relative(slot,to):
    row,=[r for r in rel if r.startswith(f'{slot:016x} ')]
    print(row)
    assert row.split()[-2:]==['R_X86_64_RELATIVE',f'{to:x}']
def rip(i):
    return i.address+i.size+i.disp
for i,to in [(sender[0x5ab689a],min(wrapper)),(wrapper[0x5ce953e],min(code)),
             (wrapper[0x5ce9595],min(code)),(code[0x5cf2e94],min(reg))]:
    relative(rip(i),to)
for i in [sender[0x5ab689a],sender[0x5ab68a0],sender[0x5ab68a2],
          wrapper[0x5ce953e],wrapper[0x5ce9595],reg[0x5ce920b],
          fire[0x5ceaa95],*code.values()]:
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
assert [code[p].disp for p in (0x5cf2e6f,0x5cf2e80,0x5cf2e90,0x5cf2e9a,0x5cf2ee7)]==[144,128,64,56,88]
assert reg[0x5ce920b].disp==24
assert code[0x5cf2e46].operands[0].imm==0x5cead40
disabled=rip(code[0x5cf2f15])
descriptor=rip(code[0x5cf2f30])
relative(descriptor,0x94d380)
size=int.from_bytes(data[descriptor-8192+8:descriptor-8192+16],'little')
for va,n,key in [(disabled,code[0x5cf2f23].operands[-1].imm,b'timers are disabled'),
                 (0x94d380,size,b'being shutdown')]:
    raw=data[va:va+n]
    assert key in raw
    print(hex(va),n,raw.hex())
rows=[list(map(int,l.split('entryrow ')[1].split())) for l in (here/'tests.log').read_text(encoding="utf-8").splitlines() if 'entryrow ' in l]
assert len(rows)==120 and len({tuple(r[:6]) for r in rows})==60
def score(c):
    def taken(p,eq):
        return eq==(c[p].mnemonic=='je')
    def word(p):
        return c[p].operands[-1].imm%(1<<64)
    def predict(units,ns,shutdown,tick,status,race):
        if taken(0x5cf2d99,units==0):
            return [0,0,units,1,0,0,0,tick]
        if taken(0x5cf2e7a,ns==word(0x5cf2e6f)):
            return [2,7,units,0,0,0,0,tick]
        if taken(0x5cf2e8a,shutdown==0):
            return [3,7,units,0,0,0,0,tick]
        if race:
            tick=word(0x5ceaa95)
        done=taken(0x5cf2ea2,tick==word(0x5cf2e9e))
        fault=done and taken(0x5cf2eee,status==0)
        timeout=not fault and taken(0x5ab68a2,done)
        return [4 if fault else int(timeout),7,units-int(done and not fault),0,
                1-race,race,int(timeout),tick]
    return sum(predict(*r[:6])==r[6:] for r in rows)
all_ops={**code,**sender,**fire}
print('matches',score(all_ops),len(rows))
assert score(all_ops)==len(rows)
for p in (0x5cf2d99,0x5cf2e6f,0x5cf2e7a,0x5cf2e8a,0x5cf2e9e,0x5cf2ea2,0x5cf2eee,0x5ceaa95,0x5ab68a2):
    i=all_ops[p]
    b=bytearray(i.bytes)
    b[int(b[0]==15) if i.mnemonic.startswith('j') else i.imm_offset]^=1
    m,=md.disasm(b,p)
    n=score({**all_ops,p:m})
    print('mutated',hex(p),b.hex(),'matches',n)
    assert n<len(rows)
def sha(b):
    return hashlib.sha256(b).hexdigest()
if len(sys.argv)>1:
    outputs=[]
    for directory in sys.argv[1:]:
        obj,=Path(directory).glob('release/deps/node115_owned_frame_send-*.o')
        section,=[s.split()[1] for s in subprocess.check_output(['objdump','-h',obj],text=True).splitlines()
                  if '.text.' in s and 'poll_entry' in s]
        raw=subprocess.check_output(['objcopy','-O','binary','--only-section='+section,obj,'/dev/stdout'])
        outputs.append(raw)
        reloc=subprocess.check_output(['objdump','-r','-j',section,obj],text=True).splitlines()[3:]
        print(section,len(raw),sha(raw),("\n".join(reloc)).rstrip(),sep='\n')
    assert len(outputs)==2 and outputs[0]==outputs[1]
    (here/'compiler.hex').write_text(raw.hex()+'\n', encoding="utf-8")
    results=[]
    for name,code in [('poll_entry',code)]:
        target=b''.join(i.bytes for i in code.values())
        assert len(target)!=len(raw)
        results.append(dict(label=name,va=hex(min(code)),size=len(target),target_sha256=sha(target),
           elf_sha256=digest,dependency='Tokio',source_sha256=sha(Path('src/node115-owned-frame-send/lib.rs').read_bytes()),
           candidate=section,offset=0,compiler_size=len(raw),compiler_sha256=sha(raw),
           raw_equal=raw==target,status='initialized path only, different extent and ABI',registration=False))
    (here/'result.json').write_text(json.dumps(results,indent=2)+'\n', encoding="utf-8")
