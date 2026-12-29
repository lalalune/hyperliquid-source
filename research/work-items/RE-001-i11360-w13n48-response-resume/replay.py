#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline instruction interpretation; only the independent Rust program runs."""
import hashlib, itertools, json, pathlib, struct, subprocess, sys, tempfile
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X
START, PENDING, READY = 0x5a61028, 0x5a6127c, 0x5a6118b
BASE, PAYLOAD, STREAM, VALUE = (X.HEAP_BASE + n for n in (0, 0x2000, 0x3000, 0x4000))

def interpret(img, capacity, length, suspensions, error, patches=None):
    m = X.Machine(img, patches=patches)
    m.memory.reset(0x5000)
    m.real = frozenset((0x5ab6ce0,))
    m.memory.write(BASE+0x11a0, 1, 0)
    m.memory.write(BASE+0x1190, 8, STREAM)
    m.memory.write(BASE+0x1198, 8, VALUE)
    m.memory.write(BASE+0x11a1, 1, 0) # response diagnostic marker off
    m.memory.write(BASE+0xe50, 8, 0)
    m.memory.write(BASE+0xe58, 8, 0)
    m.memory.write(STREAM+0x90, 2, 4000)
    pointer = PAYLOAD if capacity else 1
    events=[]; details=[]; rows=[]; visited=set()
    def encode(q):
        assert q.regs[X.RDI] == BASE+0xe60 and q.regs[X.RSI] == VALUE
        assert q.regs[X.RDX] == 0
        events.append('encode')
        q.memory.put_bytes(BASE+0xe60, struct.pack('<QQQ',capacity,pointer,length))
    def poll(q):
        assert q.regs[X.RDI] == BASE+0xea0
        events.append('poll')
        q.regs[X.RAX] = int(is_pending)
        q.regs[X.RDX] = error
        q.keep_rdx = True
    def drop(q):
        assert q.regs[X.RDI] == BASE+0xea0
        events.append('drop')
    def free(q):
        assert (q.regs[X.RDI],q.regs[X.RSI],q.regs[X.RDX]) == (pointer,capacity,0)
        events.append('free')
    m.calls.update({0x58616b0:encode,0x5ab5be0:poll,0x5a59590:drop})
    m.memory.statics[0x64df4a0] = 0x77000000
    m.slots[0x77000000] = free
    for index in range(suspensions+1):
        is_pending = index < suspensions
        events.clear()
        m.regs = [X.POISON]*16
        m.regs[X.RBX] = BASE
        m.regs[X.RSP] = X.STACK_TOP-0x1000
        m.memory.write(m.regs[X.RSP]+0x40,8,0x600005000)
        pc=START
        for _ in range(200):
            if pc in (PENDING,READY): break
            # Invalid-state and panic paths are not silently accepted.
            assert START <= pc < 0x5a610f8 or 0x5a6114a <= pc < READY or 0x5ab6ce0 <= pc < 0x5ab6deb, hex(pc)
            visited.add(pc)
            pc=m.step(X.decode(m.read_code,pc))
        else: raise AssertionError('instruction limit')
        assert m.regs[X.RSP] == X.STACK_TOP-0x1000
        assert m.memory.bytes_at(BASE+0xe60,24) == struct.pack('<QQQ',capacity,pointer,length)
        assert m.regs[X.R14] == error
        assert (pc == PENDING) == is_pending
        outer=m.memory.read(BASE+0x11a0,1); inner=m.memory.read(BASE+0x1188,1)
        rows.append(f'{outer} {inner} {m.regs[X.R14]} '+','.join(events))
        details.append({'endpoint':hex(pc),'outer_state':outer,'gate_state':inner,
                        'result_word':m.regs[X.R14], 'events':list(events)})
    return rows,details,visited

def focused(img):
    def record(a,z):
        raw=img.blob[img.offset(a):img.offset(a)+z-a]
        return {'start':hex(a),'end':hex(z),'sha256':hashlib.sha256(raw).hexdigest()}
    fdes=[record(*img.exact_fde(a)) for a in (0x5a60a50,0x5ab6ce0)]
    ranges=[(START,0x5a610f8),(0x5a6114a,READY),(0x5ab6ce0,0x5ab6deb),(0x939558,0x939568),(0x93a0f8,0x93a108)]
    relocs=[[hex(a),k,hex(v),s] for a,k,v,s in img.relocations() if a==0x64df4a0]
    assert relocs==[['0x64df4a0',8,'0x635de30',0]]
    tables={}
    for a in (0x939558,0x93a0f8):
        vals=struct.unpack('<4i',img.blob[img.offset(a):img.offset(a)+16])
        tables[hex(a)]=[hex(a+n) for n in vals]
    assert tables['0x939558']==['0x5a61052','0x5a61a98','0x5a61a89','0x5a610bf']
    return {'artifact_sha256':X.SHA256,'fdes':fdes,'ranges':[record(a,z) for a,z in ranges],
            'tables':tables,'relocations':relocs,
            'tools':{f:hashlib.sha256((ROOT/'tools'/f).read_bytes()).hexdigest()
                     for f in ('x86_115.py','elf_index.py','fde_extents.py')}}

def main():
    img=X.load_image(ROOT/'artifacts/node/115/hl-node')
    inputs=focused(img)
    record='--record' in sys.argv
    if not record: assert inputs==json.loads((P/'inputs.json').read_text(encoding="utf-8"))
    cases=[(cap,n,s,e) for cap in (0,1,1024,1025,4096) for n in sorted({0,cap})
           for s,e in itertools.product((0,1,3),(0,0x12345678,0xffffffffffffffff))]
    stdin=''.join(f'{cap} {s} {e}\n' for cap,n,s,e in cases)
    with tempfile.TemporaryDirectory(dir=P,prefix='.rust-') as tmp:
        outputs=[]
        for opt in ('0','3'):
            program=pathlib.Path(tmp)/'model'
            subprocess.run(['rustc','+1.95.0','--edition=2021','-C',f'opt-level={opt}',
                            '-C','overflow-checks=yes',str(P/'model.rs'),'-o',str(program)],check=True)
            outputs.append(subprocess.check_output([str(program)],input=stdin,text=True).splitlines())
        assert outputs[0]==outputs[1], 'Rust optimization profile mismatch'
    actual=[]; raw=[]; visited=set()
    for cap,n,s,e in cases:
        lines,details,seen=interpret(img,cap,n,s,e)
        actual+=lines; visited|=seen
        raw.append({'capacity':cap,'length':n,'suspensions':s,'word':e,'polls':details})
    assert actual==outputs[0], 'Rust/target continuation mismatch'
    # Mutants affect new parent continuation sites only; image file never changes.
    mutations={0x5a610da:0x74,0x5a610e0:1,0x5a61151:0x74,
               0x5a61169:0x75,0x5a6117e:3,0x5a610d9:0,
               0x5a61044:0x05}
    controls=[]
    for va,byte in mutations.items():
        assert img.blob[img.offset(va)]!=byte
        detected=False
        for case in ((1,1,1,0),(0,0,0,0)):
            try:
                altered=interpret(img,*case,patches={va:byte})[0]
                original=interpret(img,*case)[0]
                if altered!=original: detected=True; break
            except (AssertionError,X.Halt,X.EvidenceError,ValueError):
                detected=True; break
        assert detected, hex(va)
        controls.append({'address':hex(va),'replacement':hex(byte),'detected':detected})
    # Resume slot must bypass encoding; redirect its table destination in a copied image.
    b=bytearray(img.blob); a=0x939558
    struct.pack_into('<i',b,img.offset(a)+12,0x5a61052-a)
    modified=X.Image(bytes(b))
    assert interpret(modified,1,1,1,0)[0]!=interpret(img,1,1,1,0)[0]
    controls.append({'resume_redirect':'0x5a61052','detected':True})
    result={'cases':raw,'controls':controls,'visited':list(map(hex,sorted(visited)))}
    if record:
        (P/'inputs.json').write_text(json.dumps(inputs,indent=2)+'\n', encoding="utf-8")
        (P/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: assert result==json.loads((P/'results.json').read_text(encoding="utf-8"))
    print(f'{len(cases)} sequences, {len(actual)} polls; Rust O0/O3 and target agree; {len(controls)} controls detected')
    print('Target ELF read only; encode, inner poll, drop and deallocation are explicit hooks; parent + gate instructions interpreted')
if __name__=='__main__': main()
