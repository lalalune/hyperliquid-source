"""RE-001 #11362. Static comparison from repository root."""
import importlib.util
import struct
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'amount', Path(__file__).resolve().parents[1] / 'direct-amount/replay.py')
a = importlib.util.module_from_spec(spec)
sys.argv.append(str(Path(__file__).parent))
spec.loader.exec_module(a)

root = Path('research/work-items')
free, copy, grow, reserve, resume = 0x64df4a0, 0x64df508, 0x231dc90, 0x231e050, 0x63f0a50
for section, slots in [('.rela.dyn', {free:(8,0x635de30,''), copy:(6,0,'memcpy')}),
                       ('.rela.plt', {0x64ee178:(7,0,'_Unwind_Resume')})]:
    table = a.elf.get_section_by_name(section)
    syms = a.elf.get_section(table['sh_link'])
    actual = {r['r_offset']:(r['r_info_type'],r['r_addend'],syms.get_symbol(r['r_info_sym']).name)
              for r in table.iter_relocations() if r['r_offset'] in slots}
    assert actual == slots
    print(section,actual, flush=True)
plt = next(a.md.disasm(a.image[resume-4096:resume-4080],resume))
assert plt.mnemonic == 'jmp' and resume+plt.size+plt.disp == 0x64ee178
a.trace([plt])

def compare(va, raw, rels, bindings):
    ins = a.body(va,len(raw))
    a.trace(ins)
    target = a.image[va-4096:va-4096+len(raw)]
    placed = bytearray(raw)
    print('source',a.sha(raw),raw.hex(), flush=True)
    for r,dest in zip(rels, bindings, strict=True):
        off = r['offset']
        kind = 9 if dest in (copy,free) else 2 if dest==0x459108 else 4
        assert (r['width'],r['kind'],r['addend']) == (4,kind,-4)
        op, = [i for i in ins if i.address+i.size==va+off+4]
        assert op.mnemonic in ('call','jmp','je','lea')
        assert op.address+(op.imm_offset if kind==4 else op.disp_offset)==va+off
        assert raw[off:off+4]==bytes(4)
        struct.pack_into('<i',placed,off,dest-va-off-4)
        print('place',off,kind,hex(dest), flush=True)
    assert placed == target
    wrong = placed.copy()
    struct.pack_into('<i',wrong,rels[0]['offset'],bindings[0]+16-va-rels[0]['offset']-4)
    assert wrong != target
    for j in range(len(raw)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    print('raw',sum(x==y for x,y in zip(raw,target)),'placed',len(raw),'rejected',len(raw)+1, flush=True)
    return {i.address:i for i in ins}


def specimen(folder, filename, va):
    d = root / ('RE-002-node115-' + folder)
    r, = [x for x in a.json.loads((d/filename).read_text())['records'] if x['start']==va]
    offset = r['source_offset']
    buf = (d/('linked-code.bin' if filename.startswith('linked') else 'bodies.bin')).read_bytes()
    raw = buf[offset:offset+r['end']-va]
    assert a.sha(raw)==r['source_body_sha256']
    assert a.sha(a.image[va-4096:r['end']-4096])==r['target_body_sha256']
    print(folder,offset,a.sha(buf), flush=True)
    return raw,r


def finish(va, header, borrowed):
    raw,r = specimen('thinlto-wave4-census','census.json',va)
    partial,old = specimen('thinlto-external-slots-link','linked-comparison.json',va)
    assert 'SerializeSeq' in r['symbol'] and r['source_body_sha256']==old['unlinked_sha256']
    plan = ([header,free,copy,free,grow,reserve,free,resume] if borrowed else
            [header,copy,free,free,reserve,free,resume])
    ops = compare(va,raw,r['relocations'],plan)
    assert old['relocations']==[x for x in r['relocations'] if x['offset'] not in old['placed']]
    restored = bytearray(partial)
    for rel in old['relocations']:
        pos = rel['offset']
        assert partial[pos:pos+4]==bytes(4)
        struct.pack_into('<i',restored,pos,plan[r['relocations'].index(rel)]-va-pos-4)
    assert restored==a.image[va-4096:va-4096+len(raw)]
    assert sum(x==y for x,y in zip(partial,restored))==old['after']
    print('existing',old['after'],a.sha(partial),'additional',old['relocations'], flush=True)
    return ops


if __name__=='__main__':
    field,seq = 0x260f920,0x21f6dd0
    raw,r = specimen('rmp-collection-fields','comparison.json',field)
    assert a.image[0x459108:0x459110]==b'children'
    ops = compare(field,raw,r['relocations'],[seq,0x459108,0x25e8750,seq])
    assert ops[field+25].op_str=='edx, 8'
    assert ops[field+4].mnemonic==ops[field+68].mnemonic=='je'
    parent = a.body(0x25ddab0,1142)
    a.call(parent,0x25ddd71,field)
    a.trace([i for i in parent if 0x25ddd65<=i.address<=0x25ddd71])
    for va in [0x25e8750,0x25e7940,0x25e7c10,grow,reserve]:
        a.body(va)
    for start,end,header in [(seq,0x227e2e0,0x25e7940),(0x22521f0,0x227e1b0,0x25e7c10)]:
        collector = a.body(start,844)
        a.call(collector,start+329,end)
        a.call(collector,start+555,0x25ddf30)
        ix = {i.address-start:i for i in collector}
        transfer = [ix[n] for n in (0x118,0x11d,0x122,0x127,0x12f,0x137,0x13c)]
        a.trace(transfer)
        assert [i.disp for i in transfer]==[16,32,48,144,128,112,112]
        assert [i.reg_name(i.operands[0].reg) for i in transfer[:3]]==['xmm0','xmm1','xmm2']
        assert [i.reg_name(i.operands[1].reg) for i in transfer[3:6]]==['xmm2','xmm1','xmm0']
        assert ix[0x13c].op_str=='rsi, [rsp + 0x70]'
        assert ix[0x246].op_str=='dword ptr [rsp + 0x30], eax'
        assert ix[0x24d].op_str==hex(start+0x118)
        ops.update(finish(end,header,start==seq))

    for site,dest in [(0x227e304,0x227e31c),(0x227e1d4,0x227e24b),
                      (0x227e340,0x227e387),(0x227e1fa,0x227e261),
                      (0x227e361,0x227e3f8),(0x227e434,0x227e367),
                      (0x227e3bf,0x227e3d5),(0x227e218,0x227e22f)]:
        assert ops[site].op_str==hex(dest)
    for site in (0x227e320,0x227e1da):
        assert ops[site].op_str=='edx, dword ptr [rsi + 0x20]'
    assert ops[0x227e372].op_str=='rax, 0x2600000003'
    print('three complete FDEs, 840 bytes, zero masks', flush=True)
