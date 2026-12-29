from pathlib import Path
import sys, hashlib, json, subprocess
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, md, data, digest, rel
code=body(0x5cf6880,0x5cf69bf)
caller=body(0x5cea7c0,0x5ceaa17)
lazy=body(0x5cead40,0x5ceae75)
assert lazy[0x5ceae3e].operands[0].imm==min(caller)
assert caller[0x5cea8d0].operands[0].imm==min(code)
for i in [lazy[0x5ceae3e],caller[0x5cea8d0],*code.values()]:
    print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
i=code[0x5cf695d]
address=i.address+i.size+i.disp
message=data[address:address+code[0x5cf696b].operands[-1].imm]
assert message==b'Timer already fired'
print(hex(address),message.hex())
rows=[list(map(int,l.split('insertrow ')[1].split())) for l in (here/'tests.log').read_text(encoding="utf-8").splitlines() if 'insertrow ' in l]
assert len(rows)==150
def score(c):
    def word(p):
        return c[p].operands[-1].imm%(1<<64)
    def predict(now,t):
        if (t<=now)==(c[0x5cf689f].mnemonic=='jbe'):
            return [6,64,t,t]
        rcx=min((now^t)|word(0x5cf68a8),word(0x5cf68ac))
        ecx=(rcx.bit_length()-1)^word(0x5cf68c1)
        level=ecx*word(0x5cf68c5)>>word(0x5cf68c8)
        slot=t>>(level*word(0x5cf68e3))&word(0x5cf6908)
        return [level,slot,t,t]
    return sum(predict(*r[:2])==r[2:] for r in rows)
print('matches',score(code),len(rows))
assert score(code)==len(rows)
for p,mask in [(0x5cf689f,1),(0x5cf68ac,128),(0x5cf68c5,8),(0x5cf68c8,1),(0x5cf68e3,1),(0x5cf6908,1)]:
    i=code[p]
    b=bytearray(i.bytes)
    b[1 if i.mnemonic=='jbe' else i.imm_offset+(4 if mask==128 else 0)]^=mask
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
                  if '.text.' in s and 'insert_timer' in s]
        raw=subprocess.check_output(['objcopy','-O','binary','--only-section='+section,obj,'/dev/stdout'])
        outputs.append(raw)
        reloc=subprocess.check_output(['objdump','-r','-j',section,obj],text=True).splitlines()[3:]
        print(section,len(raw),sha(raw),("\n".join(reloc)).rstrip(),sep='\n')
    assert len(outputs)==2 and outputs[0]==outputs[1]
    (here/'compiler.hex').write_text(raw.hex()+'\n', encoding="utf-8")
    results=[]
    for name,code in [('insert_timer',code)]:
        target=b''.join(i.bytes for i in code.values())
        assert len(target)!=len(raw)
        results.append(dict(label=name,va=hex(min(code)),size=len(target),target_sha256=sha(target),
           elf_sha256=digest,dependency='Tokio',source_sha256=sha(Path('src/node115-owned-frame-send/lib.rs').read_bytes()),
           candidate=section,offset=0,compiler_size=len(raw),compiler_sha256=sha(raw),
           raw_equal=raw==target,status='detached entries, different extent and ABI',registration=False))
    (here/'result.json').write_text(json.dumps(results,indent=2)+'\n', encoding="utf-8")
