#!/usr/bin/env python3
"""MIT. Static #115 lazy clock ownership checks; never executes captured code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import load_image
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Observed complete unwind ranges, not inferred from adjacency.
FDE = {0x1547310:0x15474c1, 0x1543fb0:0x1543ffc,
       0x154d1c0:0x154d20c, 0x1567a40:0x1567a46,
       0x150ad00:0x150b305, 0x150b310:0x150baaf,
       0x5c87d50:0x5c87f6c}
RELS = {0x64f00f0:0x1567a40, 0x64e0990:0x1629690,
        0x63fdb28:0x154d1c0, 0x63fdb30:0x1543fb0,
        0x64df9f0:0x5c87d50, 0x64e0b50:0x1547310,
        0x64e0f70:0x15ed960, 0x64e0f78:0x162a9a0,
        0x64e0aa0:0x16290d0}
# Exact short anchors bind dataflow, control flow and callback selection.
ANCHORS = {
  0x150ad25:'8b05d553fe0485c00f85c6000000',
  0x150adf9:'488d05f052fe044889442410488d4424104889442430',
  0x150ae0f:'488d05ea52fe04488d0df32cef044c8d05ac2cef04488d54243089fb4889c7be01000000ff15b74bfd04',
  0x1547318:'488d7c2424ff156d96f904',
  0x1547323:'8b05d78dfa0485c00f8553010000',
  0x1547331:'8b05c18dfa0489442418488b05ae8dfa044889442410',
  0x1547347:'f20f1005a924f1feff151b9cf904',
  0x1547484:'488d05658cfa044889442410488d44241048890424',
  0x1547499:'488d3d608cfa04488d0d6966eb044c8d052266eb044889e2be01000000ff153485f904e970feffff',
  0x5c87d61:'48894db0488955b8',
  0x5c87e28:'83f9020f94c2c745c0000000008855c4488d75c0488b7db8488b45b0ff5020',
  0x5c87e47:'8b45c08703',
  0x1543fb5:'488b07488b1848c700000000004885db7422807e04017429488d7c2404ff138b44240c894308488b442404488903',
  0x154d1c5:'488b07488b1848c700000000004885db7422807e04017429488d7c2404ff138b44240c894308488b442404488903',
  0x1567a40:'ff254a8ff704',
  0x150b400:'84db741a4889d34989f4ff154057fd044c89e64889da84c00f85fd040000',
  0x1547433:'8b4424243b030f9cc07429eb3b',
  0x1547467:'8b02394424280f92c075098b013944242c0f92c0',
}
SLICES = [(0x1547310,0x15474c1),(0x1543fb0,0x1543ffc),
          (0x154d1c0,0x154d20c),(0x1567a40,0x1567a46),
          (0x150ad25,0x150ad51),(0x150adf9,0x150ae40),
          (0x150b400,0x150b41e),(0x150b91b,0x150b92d),
          (0x5c87d61,0x5c87d69),(0x5c87e28,0x5c87e4c)]

def require(ok, label):
    if not ok: raise AssertionError(label)

def check_anchor(actual, expected):
    require(actual == bytes.fromhex(expected), 'instruction/dataflow anchor')

def run(census=False):
    im = load_image(ROOT/'artifacts/node/115/hl-node', SHA)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rel = im.relative()
    def read(a,n):
        o=im.offset(a)
        return im.blob[o:o+n]
    bodies=[]; boundaries=set()
    _, unwind = eh_frame_records(im.blob, im.sections)
    for a,b in FDE.items():
        require(im.exact_fde(a)==(a,b),f'FDE {a:x}')
        raw=read(a,b-a); ins=list(md.disasm_lite(raw,a))
        require(sum(x[1] for x in ins)==b-a,'complete FDE decode')
        boundaries.update(x[0] for x in ins)
        bodies.append(dict(start=hex(a),end=hex(b),file_offset=hex(im.offset(a)),
                           sha256=hashlib.sha256(raw).hexdigest(),instructions=len(ins),
                           unwind=[r for r in unwind if r['start']==a]))
    for a,h in ANCHORS.items():
        require(a in boundaries, f'anchor boundary {a:x}')
        check_anchor(read(a,len(bytes.fromhex(h))),h)
    for a,v in RELS.items(): require(rel[a]==v,f'RELATIVE {a:x}')
    require(read(0x64f00f0,20)==bytes(16)+struct.pack('<I',3),'initial union/Once')
    require(read(0x63fdb10,24)==struct.pack('<QQQ',0,8,8),'vtable header')
    require(struct.unpack('<d',read(0x4597f8,8))[0]==180.0,'180 seconds')
    require(im.location(0x63fdad0,rel)==('library/std/src/sync/once.rs',219,20),'Once location')
    # Unique relocation referents establish the specific callback pairing.
    incoming={hex(v):[hex(k) for k,x in rel.items() if x==v]
              for v in (0x1543fb0,0x154d1c0,0x1567a40,0x1547310)}
    require(incoming=={'0x1543fb0':['0x63fdb30'],'0x154d1c0':['0x63fdb28'],
                      '0x1567a40':['0x64f00f0'],'0x1547310':['0x64e0b50']},'incoming relocation census')
    controls=0
    # Mutate each individual anchor byte below the image/body hash checks.
    for h in ANCHORS.values():
        original=bytes.fromhex(h)
        for n in range(len(original)):
            changed=bytearray(original); changed[n]^=1
            try: check_anchor(changed,h)
            except AssertionError: controls+=1
            else: raise AssertionError('accepted mutated anchor')
    for a,b in FDE.items():
        try: im.exact_fde(a+1)
        except Exception: controls+=1
        else: raise AssertionError('accepted interior as FDE start')
        require(im.exact_fde(a)!=(a,b+1),'accepted enlarged extent'); controls+=1
    # Selected callback must be +32, not its nearby +24 twin.
    require(rel[0x63fdb10+32] != rel[0x63fdb10+24],'vtable adjacent-slot control')
    controls+=1
    raw_lines=[]
    for a,b in SLICES:
        require(a in boundaries,'slice start boundary')
        rows=list(md.disasm_lite(read(a,b-a),a))
        require(sum(x[1] for x in rows)==b-a, f'slice end boundary {b:x}')
        raw_lines.append(f'[{a:#x},{b:#x})')
        for ip,size,mn,op in rows: raw_lines.append(f'{ip:08x} {read(ip,size).hex():30s} {mn} {op}'.rstrip())
    result=dict(target_sha256=SHA,coordinate='ELF virtual addresses; half-open ranges',
                fdes=bodies,relocations={hex(k):hex(v) for k,v in RELS.items()},
                incoming_relative=incoming,anchor_count=len(ANCHORS),
                rejected_controls=controls,
                tools={'python':sys.version.split()[0],'capstone':capstone.__version__,
                       'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]})
    if census:
        # GNU linear .text disassembly is a bounded census, not all possible indirect calls.
        watched={0x64f00f0,0x64f00f8,0x64f0100,0x63fdb10,0x64e0b50}
        hits=[]; direct=[]
        p=subprocess.Popen(['objdump','-d','--no-show-raw-insn','-j','.text',str(ROOT/'artifacts/node/115/hl-node')],stdout=subprocess.PIPE,text=True)
        for line in p.stdout:
            d=re.search(r'^\s*([0-9a-f]+):\s+(?:call|jmp)\s+([0-9a-f]+) ',line)
            if d and int(d[2],16) in (0x1547310,0x1543fb0,0x154d1c0,0x1567a40):
                direct.append(line.strip())
            m=re.search(r'^\s*([0-9a-f]+):.*# ([0-9a-f]+) ',line)
            if m and int(m[2],16) in watched:
                a=int(m[1],16)
                require(a in boundaries, f'new caller outside checked FDE {a:x}')
                hits.append(line.strip())
        require(p.wait()==0,'objdump census')
        result['rip_xrefs']=hits
        result['direct_xrefs']=direct
    return result,'\n'.join(raw_lines)+'\n'

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--record',action='store_true'); ap.add_argument('--census',action='store_true')
    args=ap.parse_args(); result,raw=run(args.census)
    if args.record:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (HERE/'selected-disassembly.txt').write_text(raw, encoding="utf-8")
    else:
        saved=json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
        # Tool versions are recorded; compatible versions may reproduce the evidence.
        saved.pop('tools'); result.pop('tools')
        if not args.census:
            saved.pop('rip_xrefs',None)
            saved.pop('direct_xrefs',None)
        require(result==saved,'recorded evidence changed')
        require(raw==(HERE/'selected-disassembly.txt').read_text(encoding="utf-8"),'raw disassembly changed')
    print(json.dumps({'status':'pass','fdes':len(FDE),'anchors':len(ANCHORS),'rejected_controls':result['rejected_controls'],'census':args.census}))
