#!/usr/bin/env python3
"""Static #115 post-unlink ownership witnesses. Does not execute target code."""
import hashlib, importlib.util, json, sys
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from grow_family_panic_static import _decode_lsda
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(x,msg):
    if not x: raise ValueError(msg)
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
support=load('ownership_image',ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
factsupport=load('ownership_facts',ROOT/'research/work-items/RE-006-node115-book-level-removal/verify.py')
def covered(entries,site):
    hits=[e for e in entries if e[0]<=site<e[0]+e[1]]
    require(len(hits)<=1,'overlapping LSDA rows')
    return hits[0][2] if hits else 0

def main():
    p=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334); data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest()==PIN,'target digest')
    require(capstone.__version__=='5.0.7','Capstone version')
    image=support.Image(data); _,fs=eh_frame_records(data,image.sections)
    dec=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); dec.detail=True
    count=0
    for w in p['windows']:
        a,b=map(lambda x:int(x,16),w['range']); f,=[f for f in fs if f['start']<=a and b<=f['end']]
        require([hex(f['start']),hex(f['end'])]==w['fde'],'FDE extent')
        rows=[i for i in dec.disasm(image.get(f['start'],f['end']-f['start']),f['start']) if a<=i.address<b]
        require(rows[0].address==a and rows[-1].address+rows[-1].size==b,'instruction boundaries')
        require([[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in rows]==w['rows'],'raw instruction rows')
        require(hashlib.sha256(image.get(a,b-a)).hexdigest()==w['sha256'],'window digest'); count+=len(rows)
    factsupport.check_facts(image,image.relocs(),p,dec)
    killed=0
    for c in p['controls']:
        altered=factsupport.Overlay(image,int(c['address'],16),bytes.fromhex(c['replacement']))
        try: factsupport.check_facts(altered,image.relocs(),p,dec)
        except ValueError: killed+=1
        else: raise ValueError('accepted mutation '+c['label'])
    boundaries=0
    for owner in p['owners']:
        start=int(owner['start'],16); f,=[f for f in fs if f['start']==start]
        require({k:hex(v) for k,v in f.items()}==owner['fde'],'FDE/LSDA provenance')
        record,entries=_decode_lsda(lambda a,n:(image.off(a,n),image.get(a,n)),f['lsda'],start)
        require(record==owner['lsda'],'LSDA raw bytes and decoded rows')
        decoded={i.address:i for i in dec.disasm(image.get(f['start'],f['end']-f['start']),f['start'])}
        actual=[]
        for a,_ in owner['witnesses']:
            i=decoded.get(int(a,16))
            require(i is not None and i.mnemonic=='call','witness must be a decoded FDE call')
            actual.append([a,i.bytes.hex(),i.mnemonic+' '+i.op_str])
        require(actual==owner['witness_calls'],'call bytes and targets')
        for witness in owner['witnesses']:
            site,pad=map(lambda x:int(x,16),witness)
            require(covered(entries,site)==pad,'call-to-pad witness')
            # Independent boundary controls: half-open start/end and an altered pad.
            row,=[e for e in entries if e[0]<=site<e[0]+e[1]]
            require(covered(entries,row[0])==pad and covered(entries,row[0]+row[1]-1)==pad,'inclusive interior')
            require(covered([row],row[0]-1)==0 and covered([row],row[0]+row[1])==0,'exclusive exterior')
            changed=[(a,n,d+1 if (a,n,d,k)==row else d,k) for a,n,d,k in entries]
            require(covered(changed,site)!=pad,'landing-pad corruption control'); boundaries+=1
    print(json.dumps({'target_sha256':PIN,'python':sys.version.split()[0],'capstone':capstone.__version__,'owners':len(p['owners']),'selected_windows':len(p['windows']),'selected_bytes':sum(int(w['range'][1],16)-int(w['range'][0],16) for w in p['windows']),'selected_instruction_rows':count,'instruction_facts':len(p['facts']),'operand_mutations_rejected':killed,'lsda_witnesses_and_boundary_controls':boundaries,'captured_code_executed':False,'scope':'static ownership handoffs; no whole-function or runtime identity'},indent=2))
if __name__=='__main__': main()
