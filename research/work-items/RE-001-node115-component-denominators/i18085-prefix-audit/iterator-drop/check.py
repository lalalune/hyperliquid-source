"""Check the remaining pair loop and the post-return unwind paths."""
from contextlib import redirect_stdout
from pathlib import Path
import io
import json
import runpy
import struct

parent = Path(__file__).resolve().parents[1]
with redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(parent/'map-drop/check.py'))
if not (log.getvalue() == (parent/'map-drop/raw.log').read_text()):
    raise AssertionError()
t, ctx = prior['t'], prior['ctx']
print(log.getvalue().splitlines()[0], 'map replayed')
base = Path('research/work-items/RE-002-node115-thinlto-external-slots-link')
index = (base/'linked-comparison.json').read_bytes()
if not (t.sha256(index).hexdigest() == 'ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51'):
    raise AssertionError()
rows = {r['start']: r for r in json.loads(index)['records']}
bodies = (base/'linked-code.bin').read_bytes()
cases = [(0x2823920,0x2780900,0x27757b0), (0x3d62070,0x3d59540,0x3d54190)]
for s, field, pair in cases:
    raw, c = t.decode(s,204)
    r = rows[s]
    off = r['source_offset']
    src = bodies[off:off+204]
    if not (t.sha256(src).hexdigest() == r['source_body_sha256']):
        raise AssertionError()
    masks = r['relocations']
    if not ([(m['offset'],m['width']) for m in masks] == [(k,4) for k in (48,61,118,157)]):
        raise AssertionError()
    result = t.compare(src,raw,masks)
    print('linked',off,r['source_body_sha256'],masks,result)
    if not (result['relocation_qualified'] and result['equal_non_relocation_bytes']==188):
        raise AssertionError()
    for k,dest in [(47,field),(60,field),(117,field),(156,pair),(193,0x63f0a50)]:
        if not (c[k].mnemonic=='call' and c[k].operands[0].imm==dest):
            raise AssertionError()
    for dest in (field,pair):
        w = t.windows[dest]
        if not (t.fde[dest]['end']==w['end']):
            raise AssertionError()
        if not (t.sha256(t.read('.text',dest,w['end']-dest)).hexdigest()==w['target_body_sha256']):
            raise AssertionError()
        print('callee',hex(dest),hex(w['end']),w['label'],w['target_body_sha256'])
    for k in (94,124,184,198):
        slot = s+k+6+c[k].disp
        if not (c[k].mnemonic==('jmp' if k==94 else 'call')):
            raise AssertionError()
        if not ((slot,t.slots[slot]) == ((0x64df4a0,(8,0x635de30)) if k in (94,184)
                                       else (0x64df4c0,(8,0x1680cab)))):
            raise AssertionError()
        print('slot',k,hex(slot),hex(t.slots[slot][1]))
    a = t.fde[s]['lsda']
    table = ctx['decode_lsda'](ctx['gcc'],a,ctx['va'])
    print('LSDA',hex(a),table)
    if not (table['header']['lpstart_encoding']==255):
        raise AssertionError()
    for k,landing,action in [(47,110,0),(60,130,0),(117,124,1),(156,198,1)]:
        if not (ctx['route'](table,k)==(landing,action)):
            raise AssertionError()
    for k,op,dest in [(39,'jb',67),(65,'jmp',32),(74,'je',100),(122,'jmp',133),
                      (147,'je',166),(164,'jmp',144),(173,'je',190)]:
        if not (c[k].mnemonic==op and c[k].operands[0].imm==s+dest):
            raise AssertionError()
    if not (c[109].mnemonic=='ret'):
        raise AssertionError()
    if not (c[12].op_str=='r13, qword ptr [rdi + 8]'):
        raise AssertionError()
    if not (c[16].op_str=='r15, qword ptr [rdi + 0x18]'):
        raise AssertionError()
    if not (c[20].mnemonic=='sub' and c[20].op_str=='r15, r13'):
        raise AssertionError()
    if not (c[23].mnemonic=='shr' and c[23].op_str=='r15, 6'):
        raise AssertionError()
    if not (c[32].op_str=='r12, r15' and c[35].op_str=='r15, 1'):
        raise AssertionError()
    if not (c[41].op_str=='r14, r13' and c[44].op_str=='rdi, r13'):
        raise AssertionError()
    if not (c[52].op_str==c[113].op_str=='rdi, [r14 + 0x20]'):
        raise AssertionError()
    if not (c[56].op_str==c[149].op_str=='r13, [r14 + 0x40]'):
        raise AssertionError()
    if not (c[110].op_str==c[130].op_str=='r15, rax'):
        raise AssertionError()
    if not (c[133].op_str=='r14, 0x40' and c[144].mnemonic=='dec' and c[144].op_str=='r12'):
        raise AssertionError()
    if not (c[153].op_str=='rdi, r14' and c[161].op_str=='r14, r13'):
        raise AssertionError()
    if not (c[67].op_str==c[166].op_str=='rsi, qword ptr [rbx + 0x10]'):
        raise AssertionError()
    if not (c[79].op_str==c[178].op_str=='rsi, 6'):
        raise AssertionError()
    if not (c[190].op_str=='rdi, r15'):
        raise AssertionError()
    bad = bytearray(raw)
    struct.pack_into('<i',bad,157,field-(s+161))
    edge, = t.md.disasm(bytes(bad[156:161]),s+156)
    if not (edge.operands[0].imm==field!=pair):
        raise AssertionError()
    if not (t.compare(src,bytes(bad),masks)['relocation_qualified']):
        raise AssertionError()
    print('masked +156 redirects to field',hex(field),'instead of pair',hex(pair))
    for k in (26,136,148):
        bad = bytearray(raw)
        bad[k] ^= 1
        if not (not t.compare(src,bytes(bad),masks)['relocation_qualified']):
            raise AssertionError()
        print('unmasked flip rejected',k)
