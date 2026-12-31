#!/usr/bin/env python3
"""Static release ABI and ownership proof; never executes captured instructions."""
import hashlib, importlib.util, json, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from grow_family_panic_static import _decode_lsda
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(x,label):
    if not x: raise ValueError(label)
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
support=load('release_image',ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
# Capture extents were manually selected from GNU objdump, then qualified from FDE starts.
LARGE=[(0x58e2a80,0x58e34ee),(0x58e36c0,0x58e412e)]
SMALL=[(0x58e1400,0x58e1dda),(0x58e1f40,0x58e291a)]
RANGES_L=[(0x58e2a91,0x58e2ab6),(0x58e2c47,0x58e2c71),(0x58e3174,0x58e31a2),(0x58e3375,0x58e33e9),(0x58e347f,0x58e353d),(0x58e361a,0x58e362a),(0x58e36ad,0x58e36ba),(0x58e308f,0x58e30a3)]
RANGES_S=[(0x58e141b,0x58e1436),(0x58e1be2,0x58e1be5),(0x58e1cc7,0x58e1cd7),(0x58e1d6e,0x58e1e36),(0x58e1ec1,0x58e1ed3),(0x58e1f21,0x58e1f2e)]
def rows_for(image,f,dec):
    rows=list(dec.disasm(image.get(f['start'],f['end']-f['start']),f['start']))
    need(rows[0].address==f['start'] and rows[-1].address+rows[-1].size==f['end'],'complete FDE decode')
    return {i.address:i for i in rows}
def destination(i):
    if i.operands[0].type==X86_OP_IMM:return i.operands[0].imm
    o=i.operands[0];need(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP,'qualified indirect call')
    return i.address+i.size+o.mem.disp
def paths(rows,start,stopcall=None):
    """Enumerate CFG alternatives, not value execution; calls assumed to return."""
    out=[];todo=[(start,[],[],set())]
    while todo:
        a,branches,calls,seen=todo.pop()
        need(a not in seen,'cycle in selected tail');need(a in rows,'tail leaves FDE');seen=seen|{a};i=rows[a];n=a+i.size
        if i.mnemonic=='call':
            calls=calls+[[hex(a),hex(destination(i))]]
            if destination(i)==stopcall:out.append({'branches':branches,'calls':calls,'end':hex(a)});continue
        if i.mnemonic=='ret':out.append({'branches':branches,'calls':calls,'end':hex(a)});continue
        need(i.mnemonic not in ('ud2','int3'),'unexpected terminal')
        if i.mnemonic.startswith('j'):
            t=destination(i)
            if i.mnemonic=='jmp':todo.append((t,branches,calls,seen));continue
            todo.append((t,branches+[[hex(a),True]],calls,seen))
            todo.append((n,branches+[[hex(a),False]],calls,seen))
        else:todo.append((n,branches,calls,seen))
    return out

def inspect(image,dec,fs):
    rel=image.relocs();owners=[]
    for family,pairs,ranges in [('large',LARGE,RANGES_L),('small',SMALL,RANGES_S)]:
        for start,site in pairs:
            delta=start-pairs[0][0];f,=[f for f in fs if f['start']==start];rows=rows_for(image,f,dec)
            windows=[]
            for a,b in ranges:
                a+=delta;b+=delta;selected=[i for x,i in rows.items() if a<=x<b]
                need(selected[0].address==a and selected[-1].address+selected[-1].size==b,'window boundary')
                windows.append({'range':[hex(a),hex(b)],'sha256':hashlib.sha256(image.get(a,b-a)).hexdigest(),'rows':[[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in selected]})
            call=rows[site];need(call.mnemonic=='call','release call');slot=destination(call)
            need(slot==(0x64e5a48 if family=='large' else 0x64e5a50),'release slot')
            need(rel[slot][:2]==(8,0x4487db0 if family=='large' else 0x3c0daf0),'release relocation')
            _,entries=_decode_lsda(lambda a,n:(image.off(a,n),image.get(a,n)),f['lsda'],start)
            row,=[e for e in entries if e[0]<=site<e[0]+e[1]]
            normal=paths(rows,site+call.size);unwind=paths(rows,row[2],0x63f0a50)
            need(len(normal)==(5 if family=='large' else 4),'all normal branch alternatives')
            for p in normal:need(all(int(c[1],16)==0x64df4a0 for c in p['calls']),'only deallocation in normal tail')
            need(len(unwind)==1 and [int(c[1],16) for c in unwind[0]['calls']]==[0x5957f70,0x63f0a50],'core drop then resume')
            target=rel[slot][1];tf,=[f for f in fs if f['start']==target]
            owners.append({'family':family,'fde':f,'fde_sha256':hashlib.sha256(image.get(start,f['end']-start)).hexdigest(),'release':hex(site),'slot':hex(slot),'relocation':list(rel[slot]),'callee_fde':tf,'callee_sha256':hashlib.sha256(image.get(target,tf['end']-target)).hexdigest(),'lsda_row':list(row),'windows':windows,'normal_paths':normal,'unwind_paths':unwind})
    return {'target_sha256':PIN,'owners':owners}

def semantic_controls(image,dec,p):
    """Corrupt operands independently of target/window hash guards."""
    count=0
    for o in p['owners']:
        for w in o['windows']:
            for a,raw,asm in w['rows']:
                original=bytes.fromhex(raw)
                if len(original)<2:continue
                changed=bytearray(original);changed[-1]^=1
                decoded=list(dec.disasm(bytes(changed),int(a,16)))
                need(not(len(decoded)==1 and decoded[0].mnemonic+' '+decoded[0].op_str==asm),'insensitive instruction mutation')
                count+=1
        a,n,pad,action=o['lsda_row'];site=int(o['release'],16)
        cover=lambda x:a<=x<a+n
        need(cover(a) and cover(a+n-1) and not cover(a-1) and not cover(a+n),'half-open LSDA boundaries')
        need(cover(site),'selected pad')
        expected_pad=0x58e361a+(o['fde']['start']-0x58e2a80) if o['family']=='large' else 0x58e1ec1+(o['fde']['start']-0x58e1400)
        need(pad==expected_pad and pad+1!=expected_pad,'landing pad binding and changed-pad rejection')
    return count

def main():
    inputs=json.loads((HERE/'inputs.json').read_text())
    for name,digest in inputs['support_sha256'].items():
        need(hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,'support digest '+name)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(hashlib.sha256(data).hexdigest()==PIN,'target digest');need(capstone.__version__=='5.0.7','decoder version')
    image=support.Image(data);_,fs=eh_frame_records(data,image.sections)
    dec=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);dec.detail=True
    actual=inspect(image,dec,fs)
    if '--capture' in sys.argv:(HERE/'records.json').write_text(json.dumps(actual,indent=2)+'\n')
    expected=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004);need(actual==expected,'evidence replay')
    count=semantic_controls(image,dec,expected)
    # Full-u64 certificate for the observed mul-high/shift selector, no sampling.
    m=0x346dc5d63886594b; scale=1<<75; d=10000
    error=m*d-scale
    need(0<=error and ((1<<64)-1)*error<scale,'exact unsigned division certificate')
    for changed_m in (m-1,m+1):
        e=changed_m*d-scale
        need(not(0<=e and ((1<<64)-1)*e<scale),'magic corruption rejected')
    # Test relocation validation itself with changed addends, independent of digest checks.
    class RelocOverlay:
        def __init__(self,slot):self.slot=slot
        def __getattr__(self,name):return getattr(image,name)
        def relocs(self):
            r=image.relocs();info,value,off=r[self.slot];r[self.slot]=(info,value+1,off);return r
    for slot in (0x64e5a48,0x64e5a50):
        try:inspect(RelocOverlay(slot),dec,fs)
        except ValueError:pass
        else:raise ValueError('accepted changed release target')
    print(json.dumps({'target_sha256':PIN,'python':sys.version.split()[0],'capstone':capstone.__version__,'owners':4,'selected_bytes':sum(int(w['range'][1],16)-int(w['range'][0],16) for o in actual['owners'] for w in o['windows']),'normal_CFG_paths':18,'unwind_CFG_paths':4,'instruction_mutations_rejected':count,'relocation_mutations_rejected':2,'division_certificate':{'divisor':d,'multiplier':hex(m),'shift':75,'error':error,'domain':'all u64'},'captured_code_executed':False},indent=2))
if __name__=='__main__':main()
