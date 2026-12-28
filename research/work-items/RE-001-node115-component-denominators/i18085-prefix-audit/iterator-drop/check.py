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
assert log.getvalue() == (parent/'map-drop/raw.log').read_text(encoding="utf-8")
t, ctx = prior['t'], prior['ctx']
print(log.getvalue().splitlines()[0], 'map replayed')
base = Path('research/work-items/RE-002-node115-thinlto-external-slots-link')
index = (base/'linked-comparison.json').read_bytes()
assert t.sha256(index).hexdigest() == 'ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51'
rows = {r['start']: r for r in json.loads(index)['records']}
bodies = (base/'linked-code.bin').read_bytes()
cases = [(0x2823920,0x2780900,0x27757b0), (0x3d62070,0x3d59540,0x3d54190)]
for s, field, pair in cases:
    raw, c = t.decode(s,204)
    r = rows[s]
    off = r['source_offset']
    src = bodies[off:off+204]
    assert t.sha256(src).hexdigest() == r['source_body_sha256']
    masks = r['relocations']
    assert [(m['offset'],m['width']) for m in masks] == [(k,4) for k in (48,61,118,157)]
    result = t.compare(src,raw,masks)
    print('linked',off,r['source_body_sha256'],masks,result)
    assert result['relocation_qualified'] and result['equal_non_relocation_bytes']==188
    for k,dest in [(47,field),(60,field),(117,field),(156,pair),(193,0x63f0a50)]:
        assert c[k].mnemonic=='call' and c[k].operands[0].imm==dest
    for dest in (field,pair):
        w = t.windows[dest]
        assert t.fde[dest]['end']==w['end']
        assert t.sha256(t.read('.text',dest,w['end']-dest)).hexdigest()==w['target_body_sha256']
        print('callee',hex(dest),hex(w['end']),w['label'],w['target_body_sha256'])
    for k in (94,124,184,198):
        slot = s+k+6+c[k].disp
        assert c[k].mnemonic==('jmp' if k==94 else 'call')
        assert (slot,t.slots[slot]) == ((0x64df4a0,(8,0x635de30)) if k in (94,184)
                                       else (0x64df4c0,(8,0x1680cab)))
        print('slot',k,hex(slot),hex(t.slots[slot][1]))
    a = t.fde[s]['lsda']
    table = ctx['decode_lsda'](ctx['gcc'],a,ctx['va'])
    print('LSDA',hex(a),table)
    assert table['header']['lpstart_encoding']==255
    for k,landing,action in [(47,110,0),(60,130,0),(117,124,1),(156,198,1)]:
        assert ctx['route'](table,k)==(landing,action)
    for k,op,dest in [(39,'jb',67),(65,'jmp',32),(74,'je',100),(122,'jmp',133),
                      (147,'je',166),(164,'jmp',144),(173,'je',190)]:
        assert c[k].mnemonic==op and c[k].operands[0].imm==s+dest
    assert c[109].mnemonic=='ret'
    assert c[12].op_str=='r13, qword ptr [rdi + 8]'
    assert c[16].op_str=='r15, qword ptr [rdi + 0x18]'
    assert c[20].mnemonic=='sub' and c[20].op_str=='r15, r13'
    assert c[23].mnemonic=='shr' and c[23].op_str=='r15, 6'
    assert c[32].op_str=='r12, r15' and c[35].op_str=='r15, 1'
    assert c[41].op_str=='r14, r13' and c[44].op_str=='rdi, r13'
    assert c[52].op_str==c[113].op_str=='rdi, [r14 + 0x20]'
    assert c[56].op_str==c[149].op_str=='r13, [r14 + 0x40]'
    assert c[110].op_str==c[130].op_str=='r15, rax'
    assert c[133].op_str=='r14, 0x40' and c[144].mnemonic=='dec' and c[144].op_str=='r12'
    assert c[153].op_str=='rdi, r14' and c[161].op_str=='r14, r13'
    assert c[67].op_str==c[166].op_str=='rsi, qword ptr [rbx + 0x10]'
    assert c[79].op_str==c[178].op_str=='rsi, 6'
    assert c[190].op_str=='rdi, r15'
    bad = bytearray(raw)
    struct.pack_into('<i',bad,157,field-(s+161))
    edge, = t.md.disasm(bytes(bad[156:161]),s+156)
    assert edge.operands[0].imm==field!=pair
    assert t.compare(src,bytes(bad),masks)['relocation_qualified']
    print('masked +156 redirects to field',hex(field),'instead of pair',hex(pair))
    for k in (26,136,148):
        bad = bytearray(raw)
        bad[k] ^= 1
        assert not t.compare(src,bytes(bad),masks)['relocation_qualified']
        print('unmasked flip rejected',k)
