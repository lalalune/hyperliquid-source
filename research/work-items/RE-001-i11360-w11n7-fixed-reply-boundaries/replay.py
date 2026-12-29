#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Root-runnable static target/Rust differential check. Never executes target ELF."""
import hashlib, json, pathlib, struct, subprocess, sys, tempfile
ROOT = pathlib.Path.cwd()
P = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'tools'))
import x86_115 as X
MAX = (1<<64)-1
class Overflow(Exception): pass
class Reserve(Exception): pass

def records(words):
    return b''.join(bytes((j*17+i*71+j//256)&255 for j in range(2048))+
                    struct.pack('<QQ',*words[2*i:2*i+2]) for i in range(3))

def target(img, mode, initial, words, patches=None, capacity=None):
    m = X.Machine(img, patches=patches)
    m.real = frozenset((0x5822910,0x5822b90))
    output, encoder, value, buf = [X.HEAP_BASE+n for n in (0,64,256,16384)]
    m.memory.put_bytes(value,records(words))
    m.memory.put_bytes(output,bytes([0xa5])*32)
    events=[]
    def panic(machine):
        events.append({'panic_location':hex(machine.regs[X.RDI])})
        raise Overflow()
    def copy(machine):
        dst,src,n = (machine.regs[r] for r in (X.RDI,X.RSI,X.RDX))
        events.append({'copy_offset':src-value,'length':n})
        machine.memory.put_bytes(dst,machine.memory.bytes_at(src,n))
        machine.regs[X.RAX]=dst
    def reserve(machine):
        events.append({'reserve_length':machine.regs[X.RSI],
                       'additional':machine.regs[X.RDX],
                       'align':machine.regs[X.RCX], 'element_size':machine.regs[X.R8]})
        raise Reserve()
    # Explicit endpoints, no allocator or unwind execution.
    m.memory.statics[0x64df520] = 0x7700000010
    m.memory.statics[0x64df508] = 0x7700000020
    m.slots[0x7700000010] = panic
    m.slots[0x7700000020] = copy
    m.calls[0x5963a10]=reserve
    if mode=='s':
        m.memory.put_bytes(encoder,struct.pack('<QQQ',0,0,initial))
        entry,count_at=0x5b3e300,encoder+16
    else:
        m.memory.put_bytes(encoder,struct.pack('<QQQQQ',0,0,8192 if capacity is None else capacity,buf,initial))
        m.memory.put_bytes(buf,bytes([0xa7])*initial+bytes([0xcc])*8192)
        entry,count_at=0x5b3e0b0,encoder+32
    status='ok'
    try:
        m.run(entry,{X.RDI:output,X.RSI:value,X.RDX:encoder})
        assert m.memory.read(output,8)==8
    except Overflow: status='overflow'
    except Reserve: status='reserve'
    count=m.memory.read(count_at,8)
    wire=m.memory.bytes_at(buf,count) if mode=='w' else None
    return (status,count,wire),events,m.seen

def main():
    img=X.load_image()
    relocations={slot:(kind,addend,symbol) for slot,kind,addend,symbol in img.relocations()
                 if slot in (0x64df508,0x64df520)}
    assert relocations=={0x64df508:(6,0,7),0x64df520:(8,23600544,0)}
    dynsym,dynstr=img.named['.dynsym'],img.named['.dynstr']
    name_offset=struct.unpack_from('<I',img.blob,dynsym['offset']+7*24)[0]
    name_start=dynstr['offset']+name_offset
    assert img.blob[name_start:img.blob.index(b'\0',name_start)]==b'memcpy'
    patterns=[]
    bounds=[0,250,251,65535,65536,4294967295,4294967296,MAX]
    for n in bounds: patterns.append([n]*6)
    for i in range(8): patterns.append([bounds[(i+j)%8] for j in range(6)])
    cases=[]
    for words in patterns:
        for prefix in (0,1,17): cases.append(('w',prefix,words))
        # Boundary counters around every individual marker, tail and fixed block.
        increments=[]
        for i,n in enumerate(words):
            increments.append(1)
            tail=0 if n<251 else 2 if n<65536 else 4 if n<1<<32 else 8
            if tail: increments.append(tail)
            if i%2: increments.append(2048)
        totals=[0]
        for inc in increments: totals.append(totals[-1]+inc)
        starts={0,1,17,MAX}
        for total in totals:
            starts.update(MAX-total+d for d in (-1,0,1) if 0<=MAX-total+d<=MAX)
        cases.extend(('s',start,words) for start in sorted(starts))
    inputs=''.join(f'{mode} {initial} '+ ' '.join(map(str,words))+'\n' for mode,initial,words in cases)
    # Only independently authored Rust is compiled/executed. Artifacts remain packet-local and temporary.
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as d:
        binary=pathlib.Path(d)/'model'
        outputs=[]
        for opt in ('0','3'):
            subprocess.run(['rustc','+1.95.0','--edition=2021','-C','overflow-checks=yes',
                            '-C',f'opt-level={opt}',str(P/'model.rs'),'-o',str(binary)],check=True)
            outputs.append(subprocess.check_output([str(binary)],input=inputs,text=True).splitlines())
        assert outputs[0]==outputs[1], 'Rust profile mismatch'
    rows=[]; seen=set()
    for case,line in zip(cases,outputs[0],strict=True):
        mode,initial,words=case
        result,events,visited=target(img,*case)
        status,count,wire=result
        fields=line.split()
        assert fields[:2]==[status,str(count)],(case,fields[:2],result[:2])
        if wire is not None: assert bytes.fromhex(fields[2])==wire,(case,'wire mismatch')
        seen |= visited
        rows.append({'mode':mode,'initial':initial,'words':words,'status':status,'count':count,
                     'wire_sha256':hashlib.sha256(wire).hexdigest() if wire is not None else None,'events':events})
    # Exact capacity succeeds; one short stops at reserve for each fixed copy.
    capacities=[]
    for block in range(3):
        consumed=block*2050+2
        for free in (2047,2048):
            cap=consumed+free
            result,events,visited=target(img,'w',0,[0]*6,capacity=cap)
            expected=consumed if free==2047 else (block+1)*2050
            assert result[1]==expected,(block,free,result,events)
            assert result[0]==('ok' if block==2 and free==2048 else 'reserve')
            seen |= visited
            capacities.append({'capacity':cap,'status':result[0],'count':result[1],'events':events})
    # Mutations reside only in interpreter memory; each must change an observed result.
    controls=[]
    checks=[('fixed-add-'+str(i),addr,1,'s',0,[0]*6)
            for i,addr in enumerate((0x5b3e36d,0x5b3e3c7,0x5b3e419))]
    checks += [('copy-size-'+str(i),addr,7,'w',0,list(bounds[:6]))
               for i,addr in enumerate((0x5b3e131,0x5b3e1b5,0x5b3e22e))]
    checks += [('overflow-equality-'+str(i),addr,byte,'s',MAX-(i*2050+2049),[0]*6)
               for i,(addr,byte) in enumerate(((0x5b3e366,0x87),(0x5b3e3c0,0x87),(0x5b3e415,0x77)))]
    checks += [('word-offset',0x5b3e0ce,8,'w',0,list(bounds[:6]))]
    for name,addr,byte,mode,initial,words in checks:
        baseline,_,_=target(img,mode,initial,words)
        mutant,_,_=target(img,mode,initial,words,patches={addr:byte})
        assert baseline!=mutant,name
        controls.append({'name':name,'address':hex(addr),'original':img.blob[img.offset(addr)],'mutated':byte})
    fdes=[]
    for a,b in sorted({img.fde(pc) for pc in seen}):
        fdes.append({'start':hex(a),'end':hex(b),'sha256':hashlib.sha256(img.blob[img.offset(a):img.offset(a)+b-a]).hexdigest()})
    # Pin actual outer greeting callsites; the nested fixed variant's ownership is established here.
    calls=[]
    for start,dest in ((0x58200f0,0x5b3e300),(0x5820410,0x5b3e0b0)):
        a,b=img.exact_fde(start); pc=a; found=[]
        while pc<b:
            row=X.decode(lambda va,n: img.blob[img.offset(va):img.offset(va)+n],pc)
            if row.op=='call' and row.target==dest: found.append(hex(pc))
            pc=row.next
        assert len(found)==1
        site=int(found[0],16)
        calls.append({'caller':hex(start),'callee':hex(dest),'site':found[0],
                      'call_hex':img.blob[img.offset(site):img.offset(site)+5].hex(),
                      'caller_end':hex(b),'caller_sha256':hashlib.sha256(img.blob[img.offset(a):img.offset(a)+b-a]).hexdigest()})
    result={'bindings':{hex(k):v for k,v in relocations.items()},'target':X.SHA256,'fdes':fdes,'greeting_calls':calls,'cases':rows,
            'capacity_controls':capacities,'mutations':controls}
    rendered=json.dumps(result,sort_keys=True,separators=(',',':'))+'\n'
    if '--record' in sys.argv: (P/'results.json').write_text(rendered, encoding="utf-8")
    else: assert (P/'results.json').read_text(encoding="utf-8")==rendered,'saved evidence drift'
    print(json.dumps({'status':'PASS','rust_target_cases':len(rows),'capacity_controls':len(capacities),
                      'corruption_controls':len(controls),'profiles':['opt0','opt3']}))
if __name__=='__main__': main()
