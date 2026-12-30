#!/usr/bin/env python3
"""Static #115 observations and source-only tests. Never executes captured code."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'research/work-items/RE-002-node115-std-census')]
from elf_index import sections
from fde_extents import eh_frame_records
from census import object_functions
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END=0x2b7f4e0,0x2b7f5a2

def _strict_object_pairs_211_2004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(b): return hashlib.sha256(b).hexdigest()
def require(b,msg):
 if not b: raise ValueError(msg)

def validate(code):
 # Instruction anchors establish predicates, stride, copy widths, and count destinations.
 anchors={0x11:'48b90200000000000080',0x1b:'4839c8',0x1e:'773a',
  0x2c:'4969d7c8020000',0x33:'48c7041107000000',0x48:'ba90000000',
  0x56:'4d897e08',0x5a:'488b8398000000',0x68:'48b9fdffffffffffff7f',
  0x72:'4801c1',0x75:'4883f902',0x79:'7238',0x86:'4969d4c8020000',
  0xa2:'ba90000000',0xb3:'4d8927'}
 for off, h in anchors.items():
  require(code[off:off+len(bytes.fromhex(h))]==bytes.fromhex(h),f'anchor {off:#x}')
 for off in [0x4f,0xac]:
  require(START+off+4+struct.unpack_from('<i',code,off)[0]==0x64df508,'memcpy GOT')
 return anchors

def run(args,**kw):
 print('$ '+' '.join(map(str,args)),flush=True)
 subprocess.run(args,check=True,**kw)

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--rebuild',action='store_true');ap.add_argument('--write',action='store_true');ap.add_argument('--self-test',action='store_true');a=ap.parse_args()
 raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(digest(raw)==SHA,'target digest')
 secs=sections(raw)
 def read(va,n):
  s=next(s for s in secs if s['address']<=va<s['address']+s['size'] and s['type']!=8)
  o=s['offset']+va-s['address'];return raw[o:o+n]
 fdes={r['start']:r['end'] for r in eh_frame_records(raw)[1]};require(fdes[START]==END,'FDE')
 code=read(START,END-START);anchors=validate(code)
 rel=subprocess.check_output(['objdump','-R',str(ROOT/'artifacts/node/115/hl-node')],text=True)
 require('00000000064df508 R_X86_64_GLOB_DAT  memcpy@GLIBC_2.14' in rel,'import identity')
 # Verify the incoming direct call instruction, not a byte-pattern hit alone.
 caller=subprocess.check_output(['objdump','-d','--start-address=0x233c970','--stop-address=0x233ca1b',str(ROOT/'artifacts/node/115/hl-node')],text=True)
 require('233ca16:' in caller and 'call   2b7f4e0' in caller,'incoming call')
 doc={'target_sha256':SHA,'start':START,'end':END,'body_sha256':digest(code),'body_hex':code.hex(),
  'anchors':{hex(k):v for k,v in anchors.items()},'incoming_call':0x233ca16,'incoming_fde':0x233c970,
  'helper':{'got':0x64df508,'symbol':'memcpy@GLIBC_2.14'},'claim':'partial semantic model; no byte credit',
  'new_matched_fdes':0,'new_matched_bytes':0,
  'source_sha256':digest((HERE/'harness/src/lib.rs').read_bytes())}
 if a.self_test:
  for off in anchors:
   bad=bytearray(code);bad[off]^=1
   try: validate(bad)
   except ValueError: pass
   else: raise ValueError('mutation accepted')
  print(f'{len(anchors)} instruction corruption controls rejected')
 if a.rebuild:
  work=ROOT/'work/i3921-pair-append';work.mkdir(parents=True,exist_ok=True)
  env=dict(os.environ,CARGO_TARGET_DIR=str(work/'target'))
  run(['cargo','+1.95.0','test','--offline','--locked','--manifest-path',str(HERE/'harness/Cargo.toml')],env=env)
  source=HERE/'harness/src/lib.rs'
  objects=[]
  for name in ['baseline','repeat','threshold-control']:
   src=source
   if name=='threshold-control':
    src=work/'control.rs';src.write_text(source.read_text().replace('if atag <=','if atag <'))
   obj=work/(name+'.o')
   run(['rustc','+1.95.0','--crate-type','lib','--crate-name','pair_model','-O','--emit=obj',str(src),'-o',str(obj)])
   funcs=[(bytes(c),r) for names,c,r in object_functions(obj.read_bytes()) if 'append_pair' in names]
   require(len(funcs)==1,'source function');objects.append(funcs[0])
   if name=='threshold-control':
    binary=work/'control-tests'
    run(['rustc','+1.95.0','--test',str(src),'-o',str(binary)])
    result=subprocess.run([str(binary)],capture_output=True,text=True)
    print(result.stdout);require(result.returncode!=0,'threshold control tests must fail')
  require(objects[0]==objects[1],'two rebuilds')
  require(objects[0]!=objects[2],'variant must differ')
  c,r=objects[0]
  doc['build']={'rustc':subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),
   'source_body_bytes':len(c),'source_body_sha256':digest(c),'target_body_bytes':len(code),
   'equal_extent':len(c)==len(code),'raw_equal':c==code,'relocations':r,
   'variant_bytes':len(objects[2][0]),'variant_sha256':digest(objects[2][0]),'two_builds_equal':True}
  require(c!=code,'unexpected match requires review')
  print(json.dumps(doc['build'],indent=2))
 if a.write:
  require(a.rebuild,'write requires rebuild');(HERE/'records.json').write_text(json.dumps(doc,indent=2)+'\n')
 else:
  expected=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_211_2004)
  for k,v in doc.items(): require(json.loads(json.dumps(v))==expected[k],f'record {k}')
 print('PASS: static observations and requested source checks; 0 new matched FDEs')
if __name__=='__main__':main()
