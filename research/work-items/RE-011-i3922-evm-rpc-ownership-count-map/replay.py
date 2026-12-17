#!/usr/bin/env python3
"""Static #115 route/CFG checks; never loads or executes target instructions. MIT."""
import hashlib
import json
import struct
import sys
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Names established by registration/poll packets 4 and 7; new edge is wrapper -> visitor.
ROUTES = [
 ('eth_getBlockTransactionCountByHash', 0x2d03c50, 0x2d03ddc, 0x1d75110, 0x1ec4460),
 ('eth_getBlockTransactionCountByNumber', 0x2d0a2e0, 0x2d0a46b, 0x1d73b60, 0x1f92200),
 ('eth_getSystemTxsByBlockNumber', 0x2d05000, 0x2d05182, 0x1d735d0, 0x1e94260),
 ('eth_getSystemTxsByBlockHash', 0x2d0dfd0, 0x2d0e159, 0x1d75000, 0x1e6e3c0),
 ('eth_getTransactionReceipt', 0x2d09990, 0x2d09b1e, 0x1d73da0, 0x1f16510),
 ('eth_getTransactionByHash', 0x2d0b590, 0x2d0b71e, 0x1d733a0, 0x1e74760),
]
# Exact decoded instructions: key matching, unknown-value path, duplicate guard,
# value read, missing-field guard, and typed sequence path for number.
ANCHORS = {
 0x1f92420: ('cmp', 'qword ptr [rsp + 0x18], 6'),
 0x1f92426: ('jne', '0x1f92442'),
 0x1f9242a: ('mov', 'edx, 0x626d756e'),
 0x1f92435: ('xor', 'eax, 0x7265'),
 0x1f9243c: ('je', '0x1f924d5'),
 0x1f924aa: ('call', '0x1d75560'),
 0x1f924c0: ('call', '0x1db9350'),
 0x1f924ca: ('je', '0x1f923d0'),
 0x1f924d5: ('cmp', 'r12, 6'),
 0x1f924d9: ('jne', '0x1f92704'),
 0x1f92546: ('call', '0x26e9e00'),
 0x1f9254b: ('mov', 'r12, qword ptr [rsp + 0x28]'),
 0x1f92550: ('cmp', 'r12, 6'),
 0x1f925bd: ('cmp', 'r12, 6'),
 0x1f925cb: ('jne', '0x1f922f0'),
 0x1f92608: ('call', '0x2e31fb0'),
 0x1f9273b: ('call', '0x2e31fb0'),
 0x1f9238c: ('call', '0x26e9e00'),
 0x1ec46a0: ('cmp', 'dword ptr [rsp + 0x10], 4'),
 0x1ec46a5: ('jne', '0x1ec46b4'),
 0x1ec46a7: ('cmp', 'dword ptr [r15], 0x68736168'),
 0x1ec46ae: ('je', '0x1ec4744'),
 0x1ec471a: ('call', '0x1d75560'),
 0x1ec4744: ('cmp', 'byte ptr [rsp + 0x2c], 1'),
 0x1ec4749: ('je', '0x1ec4a75'),
 0x1ec47b5: ('call', '0x298e150'),
}

def require(ok, message):
 if not ok: raise AssertionError(message)

def main():
 b = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
 require(hashlib.sha256(b).hexdigest() == SHA, 'target digest')
 secs = sections(b)
 def read(a,n):
  s = next(s for s in secs if s['type'] != 8 and s['address'] <= a and a+n <= s['address']+s['size'])
  off = s['offset']+a-s['address']
  return b[off:off+n]
 fdes = {r['start']: r for r in eh_frame_records(b)[1]}
 md = Cs(CS_ARCH_X86, CS_MODE_64)
 def ins(a):
  i = next(md.disasm(read(a,15),a), None)
  require(i is not None, f'undecodable instruction {a:#x}')
  return i
 def call(a,dest):
  i = ins(a)
  require((i.mnemonic,i.op_str)==('call',hex(dest)), f'call {a:#x} -> {dest:#x}')
 result = {'target_sha256':SHA, 'capstone':capstone.__version__, 'routes':[], 'anchors':[]}
 for name,poll,site,wrapper,visitor in ROUTES:
  require(fdes[poll]['start']<=site<fdes[poll]['end'], 'poll boundary')
  call(site,wrapper)
  call(wrapper+0x49,visitor)
  row={'method':name, 'poll':hex(poll), 'callsite':hex(site), 'wrapper':hex(wrapper), 'visitor':hex(visitor)}
  for label,a in [('wrapper',wrapper),('visitor',visitor)]:
   f=fdes[a]
   body=read(a,f['end']-a)
   decoded=list(md.disasm(body,a))
   require(sum(i.size for i in decoded)==len(body), 'complete FDE disassembly')
   row[label+'_fde']={k:hex(v) if isinstance(v,int) else v for k,v in f.items()}
   row[label+'_sha256']=hashlib.sha256(body).hexdigest()
  result['routes'].append(row)
 for a,want in ANCHORS.items():
  i=ins(a)
  require((i.mnemonic,i.op_str)==want, f'anchor {a:#x}: {i.mnemonic} {i.op_str}')
  result['anchors'].append(f'{a:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
 # Both missing and duplicate branches load the same six-byte field name.
 for a in [0x1f925d1,0x1f92704]:
  raw=read(a,7); require(raw[:3]==bytes.fromhex('488d05'),'RIP LEA')
  dest=a+7+struct.unpack('<i',raw[3:])[0]
  require(dest==0x5d3c71 and read(dest,6)==b'number','number error field')
 for a,text in [(0x4325c5,b'missing field `'),(0x43351b,b'duplicate field `')]:
  require(read(a,len(text))==text, 'error-format text')
  result.setdefault('data',[]).append({'va':hex(a),'bytes':text.hex()})
 for a,dest in [(0x1f925fc,0x4325c4),(0x1f9272f,0x43351a)]:
  raw=read(a,7)
  require(raw[:3]==bytes.fromhex('488d3d') and a+7+struct.unpack('<i',raw[3:])[0]==dest, 'error-format xref')
  result.setdefault('data_xrefs',[]).append({'instruction':hex(a),'target':hex(dest),'bytes':raw.hex()})
 # Algebraic key-predicate controls, derived from checked immediates, not target execution.
 def number(k):
  return len(k)==6 and ((int.from_bytes(k[:4],'little')^0x626d756e) | (int.from_bytes(k[4:],'little')^0x7265))==0
 def hashkey(k): return len(k)==4 and int.from_bytes(k,'little')==0x68736168
 controls=0
 for key,predicate in [(b'number',number),(b'hash',hashkey)]:
  require(predicate(key),'positive key')
  for n in range(len(key)): require(not predicate(key[:n]),'short key'); controls+=1
  require(not predicate(key+b'\0'),'long key'); controls+=1
  for pos in range(len(key)):
   for value in range(256):
    if value!=key[pos]:
     mutated=key[:pos]+bytes([value])+key[pos+1:]
     require(not predicate(mutated),'changed key'); controls+=1
 # Route substitution and boundary controls must reject plausible sibling owners.
 for name,poll,site,wrapper,visitor in ROUTES:
  sibling=next(r[3] for r in ROUTES if r[3]!=wrapper)
  try: call(site,sibling)
  except AssertionError: controls+=1
  else: raise AssertionError('sibling wrapper accepted')
  require(site!=fdes[poll]['end'], 'end is excluded')
  try: call(site+1,wrapper)
  except AssertionError: controls+=1
  else: raise AssertionError('shifted call accepted')
 # Alter the rel32 in an in-memory copy; the independent decoder must see the wrong edge.
 for _,_,site,wrapper,_ in ROUTES:
  raw=bytearray(read(site,5)); raw[1]^=1
  i=next(md.disasm(bytes(raw),site))
  require(i.op_str!=hex(wrapper),'rel32 mutation'); controls+=1
 result['controls']={'positive_keys':2,'rejected_cases':controls,'target_executed':False}
 if '--check' in sys.argv:
  require(result == json.loads((HERE / 'observations.json').read_text()), 'recorded observations drift')
  print(f'PASS: 6 ownership chains, {len(ANCHORS)} CFG anchors, 2 positive keys, {controls} rejection controls; no target execution')
 else:
  print(json.dumps(result,indent=2))

if __name__=='__main__': main()
