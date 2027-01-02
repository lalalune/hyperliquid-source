"""Close tag 14 through two nested LSDA-protected calls."""
from contextlib import redirect_stdout
from pathlib import Path
import io
import json
import runpy

import catalogue
from foundation_lsda_call_site import decode_lsda

parent = Path(__file__).resolve().parents[1]
with redirect_stdout(io.StringIO()) as log:
    ctx = runpy.run_path(str(parent/'byte-visitor/check.py'))
if not (log.getvalue() == (parent/'byte-visitor/raw.log').read_text()):
    raise AssertionError()
t = ctx['t']
print(log.getvalue().splitlines()[0], 'byte visitor comparisons replayed')
base = Path('research/work-items/RE-002-node115-deps-wave-content')
index = (base/'census.json').read_bytes()
if not (t.sha256(index).hexdigest() == '6f304ac2343c3f878864cfd2a1da288ee860a12007f606cf445715cbfe71f947'):
    raise AssertionError()
records = {r['start']:r for r in json.loads(index)['records']}
sec = t.secs['.gcc_except_table']
va = sec['address']
gcc = t.read('.gcc_except_table',va,sec['size'])

def landing(s,code,call,cut):
    a = t.fde[s]['lsda']
    table = decode_lsda(gcc,a,va)
    print('LSDA',hex(s),hex(a),table)
    if not (table['header']['lpstart_encoding']==255):
        raise AssertionError()
    def selected(tab):
        row, = [r for r in tab['call_sites'] if r['start_offset'] <= call <
                r['start_offset']+r['byte_length']]
        if not (row['start_offset']+row['byte_length']==call+code[call].size):
            raise AssertionError()
        if not (row['action']==0):
            raise AssertionError()
        return int(row['landing_pad'],16)
    if not (selected(table)==cut and code[cut-1].mnemonic=='ret'):
        raise AssertionError()
    if not (code[cut].mnemonic=='mov' and code[call].mnemonic=='call'):
        raise AssertionError()
    # In these ULEB tables the selected landing pad is one byte.
    pos = a-va+(6 if cut==55 else 10)
    if not (gcc[pos]==cut):
        raise AssertionError()
    bad = bytearray(gcc)
    bad[pos]-=1
    if not (selected(decode_lsda(bytes(bad),a,va))==cut-1):
        raise AssertionError()
    print('call',hex(s+call),'cleanup',hex(s+cut),'LSDA-only mutation',
          hex(va+pos),'redirect to ret',hex(s+cut-1),'unchanged .text')

for caller,s,visitor,unknown in [(0x2024570,0x28453e0,0x2888920,0x2cf1270),
                                 (0x3a7d0d0,0x43e9950,0x445c310,0x45a8ef0)]:
    caller_raw = t.read('.text',caller,1836)
    if not (t.sha256(caller_raw).hexdigest()==records[caller]['target_body_sha256']):
        raise AssertionError()
    c = {i.address-caller:i for i in t.md.disasm(caller_raw,caller)}
    if not (c[1297].mnemonic=='call' and c[1297].operands[0].imm==s):
        raise AssertionError()
    r = records[s]
    raw,h = t.decode(s,85)
    if not (t.sha256(raw).hexdigest()==r['target_body_sha256']):
        raise AssertionError()
    if not (r['source_offset']==596176 and 'visit_byte_buf' in r['symbol']):
        raise AssertionError()
    src = (base/'bodies.bin').read_bytes()[596176:596261]
    if not (t.sha256(src).hexdigest()==r['source_body_sha256']):
        raise AssertionError()
    masks = r['relocations']
    if not ([(m['offset'],m['width']) for m in masks]==[(k,4) for k in (20,42,73,81)]):
        raise AssertionError()
    result = t.compare(src,raw,masks)
    if not (result['relocation_qualified'] and result['equal_non_relocation_bytes']==69):
        raise AssertionError()
    print(r['build'],r['symbol'],r['source_body_sha256'],masks,result)
    if not (h[19].operands[0].imm==visitor):
        raise AssertionError()
    for k in (40,71):
        i=h[k]
        slot=i.address+i.size+i.disp
        if not (i.mnemonic=='call' and slot==0x64df4a0 and t.slots[slot]==(8,0x635de30)):
            raise AssertionError()
    if not (h[80].mnemonic=='call' and h[80].operands[0].imm==0x63f0a50):
        raise AssertionError()
    for k,end in ((30,49),(64,77)):
        if not (h[k].mnemonic=='je' and h[k].operands[0].imm==s+end):
            raise AssertionError()
    print('resolved',hex(visitor),'2 x 0x64df4a0 -> 0x635de30','PLT 0x63f0a50')
    landing(s,h,19,55)
    v={i.address-visitor:i for i in t.md.disasm(t.read('.text',visitor,156),visitor)}
    if not (v[86].operands[0].imm==unknown):
        raise AssertionError()
    landing(visitor,v,86,125)
    for delta,length,total in [(0,156,156),(0,125,125),(125,31,156)]:
        w=dict(target='node115',component='action-wire',start=visitor+delta,
               bytes=length,relocation_qualified=True)
        rows=catalogue.module_code(Path.cwd(),[{'id':'action-wire'}],{'windows':[w]})['action-wire']
        seen=sorted((a-visitor,b,m) for a,(b,m) in rows.items() if visitor<=a<visitor+156)
        print('probe',delta,length,seen)
        if not (sum(b for _,b,_ in seen)==total):
            raise AssertionError()
