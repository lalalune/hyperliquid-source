#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,re,sys
ROOT=Path(__file__).resolve().parents[3];sys.path.insert(0,str(ROOT/'tools'))
from elf_index import unwind_index
from fde_extents import eh_frame_records
TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301';P=Path(__file__).parent;R=json.loads((P/'records.json').read_text())
EXPECTED_EVIDENCE_EXACT = ['# Evidence: node115 sibling return-tag family c234–c237', '', 'Digest-bound records, raw disassembly, and fail-closed verifier are included. No captured binary is executed.']

def evidence_exact_mismatch(value):
    return None if list(value) == EXPECTED_EVIDENCE_EXACT else 'EVIDENCE.md'

EXPECTED_EXCERPTS_OBJDUMP_EXACT = ['', ' 4d4944f: cc', ' 4d49450: 53', ' 4d49451: 48 83 ec 50', ' 4d494ab: e8 e0 8d b4 ff', ' 4d494b8: c3', ' 4d494c0: 53', ' 4d494c1: 48 83 ec 50', ' 4d4951b: e8 70 8d b4 ff', ' 4d49528: c3', ' 4d49530: 53', ' 4d49531: 48 83 ec 50', ' 4d4958b: e8 00 8d b4 ff', ' 4d49598: c3', ' 4d495a0: 53', ' 4d495a1: 48 83 ec 50', ' 4d495fb: e8 90 8c b4 ff', ' 4d49608: c3', ' 4d49609: cc']

def excerpts_objdump_exact_mismatch(value):
    return None if list(value) == EXPECTED_EXCERPTS_OBJDUMP_EXACT else 'excerpts.objdump.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if evidence_exact_mismatch((_packet / 'EVIDENCE.md').read_text().splitlines()):
        raise SystemExit('EVIDENCE.md exact mismatch')
    if excerpts_objdump_exact_mismatch((_packet / 'excerpts.objdump.txt').read_text().splitlines()):
        raise SystemExit('excerpts.objdump.txt exact mismatch')

def main():
 _exact_packet_check()
 d=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(d).hexdigest()==TARGET;s,h=unwind_index(d);_,f=eh_frame_records(d,s);b={(x['start'],x['end']):x for x in f};hb={x['start']:x['fde'] for x in h};q={};p=re.compile(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s*)+)$')
 for l in (P/'excerpts.objdump.txt').read_text().splitlines():
  m=p.match(l)
  if m:q[int(m.group(1),16)]=bytes.fromhex(m.group(2))
 assert len(R)==4
 for r in R:
  a,z,u=(int(r[k],16) for k in ('start','end','fde'));assert b.get((a,z),{}).get('fde')==u;assert hb.get(a)==u;assert q.get(a)==b'\x53';assert q.get(a+1)==bytes.fromhex('4883ec50');assert q.get(z-1)==b'\xc3';c=[x for x,v in q.items() if a<=x<z and v[:1]==b'\xe8'];assert len(c)==1;assert c[0]+5+int.from_bytes(q[c[0]][1:5],'little',signed=True)==int(r['call_target'],16)
 assert q.get(0x4d4944f)==b'\xcc';assert q.get(0x4d49609)==b'\xcc';print('verified 4 node115 sibling FDEs, call targets, terminal returns, and boundaries')
if __name__=='__main__':main()
