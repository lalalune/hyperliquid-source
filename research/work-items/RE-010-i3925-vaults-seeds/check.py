"""Select both VaultRelationship next_element_seed ABIs on node #115."""
import argparse
import io
import json
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-seeds'
HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, read, relative, one, hits, masked, place, unwind = (
    prior[k] for k in 'v reg extents read relative one hits masked place unwind'.split())
STARTS = (0x233e360, 0x3b6de70)
BASES = (prior['BASE'], prior['WORK']/'RE-008-alt-spot-evm-outcome')
ROLES = ('enum', 'child', 'unit', 'enum', 'normal', 'unit', 'parent', 'location', 'overflow')
PARENT = b'struct variant VaultRelationship::Parent'
UNIT = b'\runit variant \xc0\x02::\xc0\0'


def build(out, index):
    data = (out/'release/alt_state_decode_bin').read_bytes()
    tab = ELFFile(io.BytesIO(data)).get_section_by_name('.symtab')
    fdes = extents(data)
    prior['GROUPS'][353] = STARTS
    candidates = [row for row in prior['objects'](out,[b'VaultRelationship'])
                  if len(row[1])==353 and tab.get_symbol_by_name(row[0])]
    name, body, slots = candidates[0]
    assert all(row == candidates[0] for row in candidates)
    assert all(t in name for t in ('next_element_seed', 'Copied', 'SeqDeserializer','VaultRelationship'))
    sym, = tab.get_symbol_by_name(name)
    a = sym['st_value']
    assert fdes[a]['end']-a == sym['st_size'] == 353
    assert masked(body, slots, read(data,a,353))
    role_names = {}
    for r, role in zip(slots, ROLES, strict=True):
        assert r['addend'] == -4 and role_names.setdefault(role,r['symbol']) == r['symbol']
        r['role'] = role
        if role in ('enum','child','normal'):
            lit = dict(enum=b'VaultRelationship',child=b'Child',normal=b'Normal')[role]
            assert read(data,relative(data,a+r['offset']),len(lit)) == lit
    assert 'UntaggedUnitVisitor' in role_names['unit']
    assert 'VaultRelationship' in role_names['parent'] and 'visit_u8' in role_names['parent']
    assert 'panic_const_add_overflow' in role_names['overflow']
    selected = {role_names[k]:k for k in ('unit','parent','overflow')}
    helpers = {}
    for s,b,rs in prior['objects'](out,[s.encode() for s in selected]):
        assert helpers.setdefault(selected[s],(b,rs)) == (b,rs)
    assert {k:len(b) for k,(b,rs) in helpers.items()} == dict(unit=108+index,parent=125,overflow=25)
    return data, name, body, slots, fdes[a], helpers


def predict(data,fdes,index,helpers):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    rel = prior['refs'](data)

    def edges(a):
        assert a not in STARTS
        for ins in cs.disasm(read(data,a,fdes[a]['end']-a),a):
            if 'rip' in ins.op_str:
                yield ins.address+ins.size+ins.disp
            elif ins.mnemonic == 'call' and ins.operands[0].type == capstone.CS_OP_IMM:
                yield ins.operands[0].imm

    seq = prior['SEQ'][index]
    assert fdes[seq]['end']-seq == 556
    refs = list(edges(seq))
    enum, child, normal, length = (refs[i] for i in (1,2,5,9))
    assert read(data,enum,17)==b'VaultRelationship'
    assert child == normal+6 and read(data,normal,11)==b'NormalChild'
    length_refs = list(edges(length))
    display, custom = length_refs[1], length_refs[-1]
    options = {k:hits(data,fdes,*h) for k,h in helpers.items()}
    overflow = one(x for x,y in rel.items() if y==one(options['overflow']))

    def linked(a, lit):
        refs = list(edges(a))
        if refs[-1] != custom or display not in refs or refs[0]+24 not in rel:
            return False
        method = rel[refs[0]+24]
        return method in fdes and any(x<0x1000000 and read(data,x,len(lit))==lit for x in edges(method))

    unit = one(a for a in options['unit'] if linked(a,UNIT))
    parent = one(a for a in options['parent'] if linked(a,PARENT))
    conversion = (b'\x0f\xb6\xc2', b'\x40\x0f\xb6\xc6')[index]
    assert read(data,unit+8,len(conversion)) == conversion
    assert read(data,parent+8,4) == b'\x40\x0f\xb6\xc6'
    unit_table = next(edges(unit))
    locations = [x for x,y in rel.items() if y<0x1000000 and
                 read(data,x+8,16)==struct.pack('<QII',64,1096,17) and
                 read(data,y,64).endswith(b'serde_core/src/de/value.rs')]
    location = one(x for x in locations if abs(x-unit_table)<16384)
    dest = dict(enum=enum,child=child,normal=normal,unit=unit,parent=parent,
                location=location,overflow=overflow)
    return dict(destinations=dest,unit_edges=list(edges(unit)),parent_edges=list(edges(parent)),
                sibling=seq,locations=locations,helper_counts={k:len(z) for k,z in options.items()})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 4
    data = v.load_target()
    fdes = extents(data)
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    registry = reg.load()['windows']
    blank = bytearray(data)
    for a,n in ((STARTS[0],353),(STARTS[1],353),(0x2863d20,398),(0x4445240,398)):
        pos = text['sh_offset']+a-text['sh_addr']
        assert fdes[a]['end']==a+n and data[pos:pos+n]==read(data,a,n)
        blank[pos:pos+n] = bytes(n)
    print(v.TARGET_SHA256, 'both seeds and both byte readers erased during prediction')
    updates, rows, packed = [], [], b''
    for i,a in enumerate(STARTS):
        result = build(args.dirs[2*i],i)
        assert result == build(args.dirs[2*i+1],i)
        local, name, body, slots, src, helpers = result
        census = json.loads((BASES[i]/'census.json').read_bytes())
        assert census['target_sha256'] == v.TARGET_SHA256
        w, = [w for w in census['windows'] if w['start']==a]
        assert w['component']=='vaults' and w['end']==a+353 and w['body_sha256']==v.sha(body)
        assert (BASES[i]/'bodies.bin').read_bytes()[w['offset']:w['offset']+353]==body
        assert w['relocations']==[{k:r[k] for k in ('offset','type','addend')} for r in slots]
        assert hits(data,fdes,body,slots)==[a]
        proof = predict(bytes(blank),fdes,i,helpers)
        assert proof==predict(data,fdes,i,helpers)
        dest = proof['destinations']
        code = place(body,slots,a,dest)
        raw = read(data,a,353)
        assert code==raw and hits(data,fdes,code,[])==[a] and v.sha(code)==w['target_body_sha256']
        assert not masked(body,slots,read(data,STARTS[1-i],353))
        assert not masked(body,slots,read(data,a+1,353)) and not masked(body,slots,raw[:-1])
        assert not masked(body,slots,bytes([raw[0]^1])+raw[1:])
        for key in dest:
            assert place(body,slots,a,dict(dest,**{key:dest[key]+1}))!=raw
        frame = unwind(local,src,data,fdes[a])
        before = sum(x==y for x,y in zip(body,raw))
        assert before==w['raw_equal_bytes']
        print(hex(a),hex(a+353),v.sha(local),before,'->',len(code),
              'unit',hex(dest['unit']),'parent',hex(dest['parent']),
              'CIE/FDE equal after placement, other ABI, short, shift, flip and wrong targets rejected')
        rows.append(dict(start=a,end=a+353,proof=proof,symbol=name,slots=slots,unwind=frame,
                         target_frame=fdes[a],object_sha256=v.sha(body),placed_sha256=v.sha(code),
                         raw_before=before,raw_after=len(code)))
        old, = [r for r in registry if r['target']=='node115' and r['start']<a+353 and r['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'node115-alt-decode{12+i}-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+353 and old['source']['body_sha256']==v.sha(body)
        assert old['target_body_sha256']==v.sha(code)
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),
                      length=len(code),body_sha256=v.sha(code))
        update = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                      boundary_basis='Complete #115 FDE and rebuilt STT_FUNC, placement and frame replay in RE-010-i3925-vaults-seeds')
        del update['relocations']
        updates.append(update)
        packed += code
    files = {'placed.bin':packed,'records.json':(json.dumps(dict(target_sha256=v.TARGET_SHA256,
             records=rows),sort_keys=True,indent=1)+'\n').encode()}
    for path,content in files.items():
        if args.write:
            (HERE/path).write_bytes(content)
        assert (HERE/path).read_bytes()==content
    if args.register:
        reg.replace_windows(updates,evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()
