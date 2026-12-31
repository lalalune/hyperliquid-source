"""RE-010 #3925. Borrowed Vault fields placed from parent keys and iterator xrefs."""
import argparse
import json
import runpy
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
vec = runpy.run_path(str(HERE.parent/'RE-010-i3925-vaults-vec-placement/check.py'))
v, reg = vec['v'], vec['reg'].vreg
extents, frame = vec['extents'], vec['frame']
PACKET = str(HERE.relative_to(v.ROOT))
# Borrowed Vault, borrowed record, owned pair, visit_map, and ordered field inventory.
REGIONS = [
    (0x28b9e30,0x28baef0,0x2287b80,0x2862730,
     dict(user_states=0x293e850,leader_commission=0x293d5d0,lockup_duration=0x2940ae0,s=0x293d110)),
    (0x44a66f0,0x44a7470,0x41bd090,0x4444750,
     dict(user_states=0x44f6ac0,s=0x44fc0b0)),
    (0x4d7ee30,0x4d7f3b0,0x5316e80,0x4d623a0,
     dict(user_states=0x4e0de30,lockup_duration=0x4e0dab0,s=0x4e0d660)),
]


def build(out):
    release = out/'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for p in sorted((release/'deps').glob(v.BIN_NAME+'-*.rcgu.o')):
        obj = p.read_bytes()
        if not p.name.endswith('.rcgu.o.rcgu.o') and obj.startswith(b'\x7fELF'):
            for name,body,slots in v.object_relocated_functions(obj):
                funcs[name] = body,slots
    exe = release/v.BIN_NAME
    linked = exe.read_bytes()
    fdes = extents(linked)
    result = {}
    with exe.open('rb') as stream:
        tab = ELFFile(stream).get_section_by_name('.symtab')
        for name,(b,rs) in funcs.items():
            if 'serialize_field' not in name or len(b) not in (126,139,289):
                continue
            key = bytes.fromhex(rs[0]['rodata_bytes']).decode()
            assert key not in result
            sym, = tab.get_symbol_by_name(name)
            a = sym['st_value']
            row = fdes[a]
            assert sym['st_size'] == row['end']-a == len(b) and row['lsda'] is None
            assert v.bp.compare(b,v.va_bytes(linked,a,len(b)),rs)['relocation_qualified']
            helpers = {r['symbol']: funcs[r['symbol'].removeprefix('.text.')] for r in rs if r['kind']==4}
            result[key] = name,b,rs,helpers,(row,frame(linked,row,'cie'),frame(linked,row,'fde'))
    assert set(result) == set(REGIONS[0][-1])
    return result


def predict(data,fdes,builds):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True

    def size(a):
        return fdes[a]['end']-a

    def ins(a):
        return cs.disasm(v.va_bytes(data,a,size(a)),a)

    def calls(a):
        return [(i.address,i.operands[0].imm) for i in ins(a)
                if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]

    def keyref(a,key):
        q, = {i.address+i.size+i.disp for i in ins(a)
              if i.mnemonic == 'lea' and 'rip' in i.op_str
              and v.va_bytes(data,i.address+i.size+i.disp,len(key)) == key}
        return q

    collectors = {a:calls(a) for a in fdes if size(a) in (1451,1631)}
    assert len(collectors) == 87
    results = {}
    for parent,record,pair,visit,fields in REGIONS:
        pc,rc = calls(parent),calls(record)
        assert size(pair) == 579
        matching = [a for a,c in collectors.items() if {pair,record} <= {d for _,d in c}]
        seq, = matching
        string, = {d for _,d in rc if size(d) in (1184,1270,1201)}
        assert string in dict(pc).values()
        anchor = keyref(visit,b'VaultRelationshipnormalchildparent')+len(b'VaultRelationship')
        tail = v.va_bytes(data,anchor,512)
        assert tail.count(b'DU') == 1
        mode = anchor+tail.index(b'DU')
        leader = keyref(parent,b'leaderuser_states')
        allow = keyref(parent,b'allow_deposits')
        keys = dict(user_states=leader+len(b'leader'),
                    leader_commission=leader+len(b'leaderuser_states'),
                    lockup_duration=allow-len(b'lockup_duration'),
                    s=keyref(parent,b'always_close_on_withdraw')+len(b'always_close_on_withdraw'),
                    D=mode,U=mode+1)
        assert all(v.va_bytes(data,d,len(k)) == k.encode() for k,d in keys.items())
        places = dict(write_str=string,collect_seq=seq)
        if 'lockup_duration' in fields:
            fp, = {d for _,d in rc if size(d) == 417}
            places['write_f64'] = fp
        for key,a in fields.items():
            site, = [p for p,d in pc if d == a]
            dests = []
            for r in builds[key][2]:
                if r['kind'] == 2:
                    d = keys[bytes.fromhex(r['rodata_bytes']).decode()]
                else:
                    d, = [vaddr for role,vaddr in places.items() if role in r['symbol']]
                dests.append(d)
            results[a] = dict(key=key,parent=parent,site=site,record=record,record_calls=rc,
                              pair=pair,collector=seq,collector_calls=collectors[seq],
                              visitor=visit,anchor=anchor,keys=keys,places=places,destinations=dests)
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--register',action='store_true')
    args = parser.parse_args()
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256)
    builds = build(args.dirs[0])
    assert args.dirs[0].resolve() != args.dirs[1].resolve() and builds == build(args.dirs[1])
    blind = bytearray(data)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va

    for key,(_,body,slots,_,_) in builds.items():
        hits = v.masked_hits(data,body,slots)
        assert hits == [fields[key] for *_,fields in REGIONS if key in fields]
        print(key,len(body),v.sha(body),[hex(a) for a in hits])
        for a in hits:
            for slot in slots:
                pos = base+a+slot['offset']
                assert blind[pos:pos+4] != bytes(4)
                blind[pos:pos+4] = bytes(4)
    predictions = predict(blind,fdes,builds)
    assert predictions == predict(data,fdes,builds)
    bodies, rows = b'', []
    for a,proof in predictions.items():
        name,body,slots,helpers,frames = builds[proof['key']]
        dests = proof.pop('destinations')
        code,row = vec['measure'](data,fdes,a,body,slots,dests,frames)
        row.update(symbol=name, witnesses=proof, offset=len(bodies), helpers={})
        for s,d in zip(slots,dests):
            if s['kind'] != 4 or hex(d) in row['helpers']:
                continue
            b,rs = helpers[s['symbol']]
            target = v.va_bytes(data,d,fdes[d]['end']-d)
            mask = v.mask_of(rs)
            diffs = None
            if len(b) == len(target):
                diffs = [i for i,(x,y) in enumerate(zip(b,target)) if x!=y and i not in mask]
            row['helpers'][hex(d)] = dict(size=len(b),target_size=len(target),
                object_sha256=v.sha(b),target_sha256=v.sha(target),
                mask_offsets=[r['offset'] for r in rs],unmasked_diffs=diffs)
            print('helper',hex(d),len(b),len(target),None if diffs is None else len(diffs))
        rows.append(row)
        bodies += code
    assert len({r['start'] for r in rows}) == 9 and len(bodies) == 1662
    print('two builds, unchanged predictions with zeroed operands',
          sum(len(r['slots']) for r in rows),'slots',len(bodies),'bytes')
    files = {'bodies.bin':bodies, 'records.json':(json.dumps(
        dict(target_sha256=v.TARGET_SHA256,records=rows),indent=1, sort_keys=True)+'\n').encode()}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        assert (HERE/path).read_bytes() == b
    windows = reg.load()['windows']
    changes = []
    for row in rows:
        old, = [w for w in windows if w['target']=='node115' and w['start']==row['start']]
        if old['evidence'] == PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and old['end']==row['end']
        assert old['source']['body_sha256']==row['object_sha256']
        assert old['target_body_sha256']==row['sha256']
        new = dict(old,prior_candidate=old,evidence=PACKET+'/records.json',
            boundary_basis='Complete node #115 .text FDE, two Rust builds, parent keys, record and pair references, CIE and rebased FDE equal',
            source=dict(path=PACKET+'/bodies.bin',encoding='binary',offset=row['offset'],body_sha256=row['sha256']))
        del new['relocations']
        changes.append(new)
    if args.register:
        reg.replace_windows(changes,evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()
