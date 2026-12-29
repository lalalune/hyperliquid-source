#!/usr/bin/env python3
"""MIT. Static ELF ownership checks; never loads or executes captured code."""
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import unwind_index
from fde_extents import eh_frame_records
PACKET = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def need(ok, message):
    if not ok: raise ValueError(message)

class Image:
    def __init__(self, data):
        self.data=data
        self.sections, header=unwind_index(data)
        _, fdes=eh_frame_records(data,self.sections)
        index={(r['start'],r['fde']) for r in header}
        self.fdes={r['start']:r['end'] for r in fdes if (r['start'],r['fde']) in index}
        self.starts=sorted(self.fdes)
        self.reloc={a:(info,add) for a,info,add in struct.iter_unpack('<QQq',self.section('.rela.dyn'))}
        self.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); self.md.detail=True
    def sec(self,name): return next(s for s in self.sections if s['name']==name)
    def section(self,name):
        s=self.sec(name);return self.data[s['offset']:s['offset']+s['size']]
    def offset(self,a,n):
        for s in self.sections:
            if s['address']<=a and a+n<=s['address']+s['size']:
                return s['offset']+a-s['address']
        raise ValueError('unmapped range')
    def read(self,a,n):
        o=self.offset(a,n);return self.data[o:o+n]
    def owner(self,a):
        i=bisect.bisect_right(self.starts,a)-1
        if i<0:return None
        start=self.starts[i];return start if a<self.fdes[start] else None
    def insns(self,a,end):
        rows=list(self.md.disasm(self.read(a,end-a),a))
        need(rows and rows[-1].address+rows[-1].size==end,'incomplete disassembly')
        return rows
    def ptr(self,a):
        if a in self.reloc:
            info,add=self.reloc[a];need(info==8,'not RELATIVE');return add
        return struct.unpack('<Q',self.read(a,8))[0]

import subprocess
import tempfile
BOUNDS={0x478fcd0:0x478ff4c,0x5472380:0x547248f,0x5472490:0x547259a,
        0x54725a0:0x547260d,0x4ad6880:0x4ad6f69,0x4acfff0:0x4ad2650,
        0x58c9740:0x58c99dd}
CORE=[0x478fcd0,0x5472380,0x5472490,0x54725a0]
# Sparse source windows. Full FDE hashes and complete core branch/call lists below.
RANGES=[(0x478fd0b,0x478fd52),(0x478fd7d,0x478fdac),(0x478fe96,0x478febd),
 (0x547238d,0x54723e6),(0x5472420,0x547248f),(0x547249a,0x5472512),
 (0x54725a0,0x54725f2),(0x4ad05d0,0x4ad0602),(0x4ad1f60,0x4ad1f7a),
 (0x58c97f1,0x58c9826),(0x58c97c0,0x58c97dc),(0x4ad1913,0x4ad1922),
 (0x4ad1967,0x4ad197d),(0x4ad6c98,0x4ad6ca6),(0x4ad6d20,0x4ad6d47)]
CALLS={0x58c97fe:0x4acfff0,0x4ad05e6:0x478fcd0,0x4ad1f6b:0x478fcd0,
       0x478fda7:0x5472380,0x5472395:0x4ad6880,0x54723be:0x479cce0,
       0x5472432:0x47aaa80,0x4ad6ca1:0x5472490,0x4ad6d2b:0x5472490,
       0x4ad6d56:0x54725a0}
OPS={0x478fd2e:('cmp','eax, 1'),0x478fd31:('je','0x478fda0'),
 0x478fd97:('cmp','eax, 1'),0x478fd9a:('jne','0x478feb3'),
 0x478feaa:('cmp','eax, 1'),0x478fead:('je','0x478fda0'),
 0x478fd84:('rol','dx, 8'),0x478fea0:('bswap','eax'),
 0x478feb3:('mov','byte ptr [rbx + 8], 4'),0x478feb7:('mov','dword ptr [rbx + 0xc], eax'),
 0x54723a3:('cmp','cl, 9'),0x54723a6:('jne','0x54723e6'),
 0x54723a8:('cmp','al, 1'),0x54723aa:('jne','0x5472420'),
 0x54723b6:('mov','ecx, 0xb'),0x547242a:('mov','ecx, 9'),
 0x54723c3:('cmp','byte ptr [rsp], 9'),0x54723c7:('jne','0x5472453'),
 0x5472437:('cmp','byte ptr [rsp], 1'),0x547243b:('jne','0x547246a'),
 0x54723dd:('mov','byte ptr [rbx + 1], 1'),0x547247c:('mov','byte ptr [rbx + 1], 0'),
 0x54724b1:('mov','word ptr [rax], 9'),0x5472505:('mov','word ptr [rax], 0x109'),
 0x54725ba:('mov','word ptr [rdi], 9'),0x54725e9:('mov','word ptr [rdi], 0x109')}

def decode(im): return {i.address:i for a,b in BOUNDS.items() for i in im.insns(a,b)}
def semantic(im):
 d=decode(im)
 for a,(mn,op) in OPS.items():need((d[a].mnemonic,d[a].op_str)==(mn,op),'operand '+hex(a))
 for a,b in CALLS.items():need(d[a].mnemonic=='call' and d[a].op_str==hex(b),'call '+hex(a))
 for a,n,w in [(0x936142,11,b'Broadcaster'),(0x93ea98,9,b'EvmTxHash')]:need(im.read(a,n)==w,'payload type')
 names=[]
 for slot,w in [(0x64aa040,b'Evm'),(0x64aa050,b'Broadcaster')]:
  n=struct.unpack('<Q',im.read(slot+8,8))[0];need(n==len(w),'variant length')
  need(im.read(im.ptr(slot),n)==w,'variant pointer/name');names.append(w)
 # Independently recover bytewise name predicates in 0x5472490.
 for lo,hi,w in [(0x54724a0,0x54724b1,names[0]),(0x54724c4,0x5472505,names[1])]:
  cmp=[i for i in d.values() if lo<=i.address<hi and i.mnemonic=='cmp']
  need(bytes(i.operands[1].imm for i in cmp)==w,'name comparator bytes')
 return d,names

def direct_xrefs(im):
    # E8 byte prefilter is only a candidate; validate from actual owning FDE.
    targets=set(CORE+[0x4acfff0,0x58c9740]);data=im.section('.text');base=im.sec('.text')['address']
    pos=0;found=[];cache={}
    while True:
        pos=data.find(b'\xe8',pos)
        if pos<0:break
        if pos+5<=len(data):
            dst=base+pos+5+struct.unpack_from('<i',data,pos+1)[0]
            if dst in targets:
                a=base+pos;owner=im.owner(a)
                if owner is not None:
                    if owner not in cache:cache[owner]={i.address:i for i in im.insns(owner,im.fdes[owner])}
                    i=cache[owner].get(a)
                    if i and i.mnemonic=='call' and i.op_str==hex(dst):found.append([hex(a),hex(dst),hex(owner),hex(im.fdes[owner])])
        pos+=1
    return found

def collect(im):
 d,names=semantic(im); bodies=[];edges=[];calls=[]
 for a,b in BOUNDS.items():
  need(im.fdes.get(a)==b,'FDE extent')
  bodies.append([hex(a),hex(b),hex(im.offset(a,b-a)),hashlib.sha256(im.read(a,b-a)).hexdigest()])
 for a in CORE:
  for i in im.insns(a,BOUNDS[a]):
   if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
    dst=i.operands[0].imm;need(dst in d,'branch instruction alignment')
    edges.append([hex(i.address),i.mnemonic,hex(dst)])
   if i.mnemonic=='call':
    op=i.operands[0];target=i.op_str
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     slot=i.address+i.size+op.mem.disp;target=[hex(slot),hex(im.ptr(slot))]
    calls.append([hex(i.address),target])
 windows=[]
 for a,b in RANGES:
  need(a in d and (b in d or b in BOUNDS.values()),'window alignment '+hex(a))
  rows=im.insns(a,b);windows.append([hex(a),hex(b),im.read(a,b-a).hex(),[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in rows]])
 return dict(target=DIGEST,fdes=bodies,core_branches=edges,core_calls=calls,direct_xrefs=direct_xrefs(im),
             selected_calls=[[hex(a),hex(b)] for a,b in CALLS.items()],windows=windows,
             variants=[[hex(s),hex(im.ptr(s)),struct.unpack('<Q',im.read(s+8,8))[0]] for s in [0x64aa040,0x64aa050]])

def compare_rust(im):
 _,names=semantic(im);rows=[];expected=[]
 def add(cmd,out):rows.append(cmd);expected.append(out)
 # All one-byte substitutions, proper prefixes, suffixes and empty input.
 keys={b'',b'evm',b'broadcaster',b'Evm\0',b'Broadcaster\0'}
 for w in names:
  keys.update(w[:n] for n in range(len(w)+1))
  keys.update(w[:i]+bytes([x])+w[i+1:] for i in range(len(w)) for x in range(256))
 for w in sorted(keys):add('k '+(w.hex() or '-'),str(names.index(w)) if w in names else 'unknown')
 # Test every map16 count, fixmap counts, map32 width/count boundaries and prefixes.
 headers={b'',*(bytes([n]) for n in range(256))}
 headers.update(b'\xde'+n.to_bytes(2,'big') for n in range(65536))
 for n in [0,1,2,15,16,255,256,65535,65536,0x7fffffff,0xffffffff]:
  h=b'\xdf'+n.to_bytes(4,'big');headers.add(h);headers.update(h[:i] for i in range(1,5))
 for h in sorted(headers):
  if not h:out='eof:0'
  elif h[0] in range(0x80,0x90):
   n=h[0]-0x80;out='map:1' if n==1 else f'count:{n}:1'
  elif h[0] in (0xde,0xdf):
   used=3 if h[0]==0xde else 5
   if len(h)<used:out=f'fallback-truncated:{len(h)}'
   else:
    n=int.from_bytes(h[1:used],'big');out=f'map:{used}' if n==1 else f'count:{n}:{used}'
  else:out='fallback:1'
  add('h '+(h.hex() or '-'),out)
 # Opaque child controls cover every tag byte and distinct patterned data.
 for keytag,selector,childtag in [(t,s,9) for t in range(256) for s in (0,1)]+[(9,s,t) for s in (0,1) for t in range(256)]:
  key=bytearray((i*17+3)%256 for i in range(32));key[:2]=bytes([keytag,selector])
  child=bytearray((i*29+7)%256 for i in range(40));child[0]=childtag
  out=bytearray([0xa5]*40)
  if keytag!=9:route='key-error';out[0]=1;out[8:]=key
  else:
   route=['evm','broadcaster'][selector]
   ok=childtag==9 if selector else childtag!=1
   if ok:
    out[:2]=bytes([0,selector]);n=20 if selector else 32;out[2:2+n]=child[1:1+n]
   else:out[0]=1;start=0 if selector else 8;out[8:]=child[start:start+32]
  add('p '+key.hex()+' '+child.hex(),route+':'+out.hex())
 with tempfile.TemporaryDirectory(prefix='rmp-broadcaster-',dir=ROOT/'work') as tmp:
  binary=str(Path(tmp)/'model')
  subprocess.run(['rustc','--edition=2021','-C','opt-level=2',str(PACKET/'model.rs'),'-o',binary],check=True)
  subprocess.run(['rustc','--edition=2021','-C','opt-level=2',str(PACKET/'model.rs'),'-o',binary+'-second'],check=True)
  need(Path(binary).read_bytes()==Path(binary+'-second').read_bytes(),'two Rust builds differ')
  print('Rust executable two-build SHA-256:',hashlib.sha256(Path(binary).read_bytes()).hexdigest())
  got=subprocess.run([binary],input='\n'.join(rows)+'\n',text=True,capture_output=True,check=True).stdout.splitlines()
  need(got==expected,'Rust semantic comparison')
 print(f'PASS Rust: {len(keys)} key cases; {len(headers)} header cases; 1024 opaque-child adapter cases')
 print('Rust comparison is against static semantic expectations, not captured-code execution or byte identity.')

def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(hashlib.sha256(data).hexdigest()==DIGEST,'target digest')
 im=Image(data);actual=collect(im)
 if '--write' in sys.argv:(PACKET/'observations.json').write_text(json.dumps(actual,indent=2)+'\n', encoding="utf-8")
 need(actual==json.loads((PACKET/'observations.json').read_text(encoding="utf-8")),'original observations')
 for a in [0x478fd31,0x478fd97+2,0x478feaa+2,0x54723a8+2,0x54724a0+2,0x54723be+1]:
  off=im.offset(a,1);changed=bytearray(data);changed[off]^=1;im.data=changed
  try:semantic(im)
  except (ValueError,IndexError):pass
  else:raise ValueError('accepted corruption '+hex(a))
  finally:im.data=data
  print('rejected semantic corruption',hex(a))
 old=im.reloc[0x64aa040];im.reloc[0x64aa040]=(8,im.ptr(0x64aa050))
 try:semantic(im)
 except ValueError:pass
 else:raise ValueError('accepted variant relocation corruption')
 finally:im.reloc[0x64aa040]=old
 for a,b in BOUNDS.items():
  need(im.owner(a)==a and im.owner(b-1)==a and im.owner(b)!=a,'half-open FDE')
  need(a+1 not in im.fdes,'interior FDE')
 compare_rust(im)
 print('PASS: 7 FDE pins, 4 complete core branch/call lists, 7 corruption controls, 7 FDE boundary controls')
 print('No captured execution, normalization masks, registry changes or gate credit.')
if __name__=='__main__':main()
