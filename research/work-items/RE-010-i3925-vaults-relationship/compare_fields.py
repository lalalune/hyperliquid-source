"""RE-010 #3925. Resolve the Vault relationship field in both writer modes."""
import argparse
import json
import re
import runpy
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent/'RE-010-i3925-vaults-vec-placement/check.py'))
v, reg = prior['v'], prior['reg'].vreg
extents, frame = prior['extents'], prior['frame']
PACKET = str(HERE.relative_to(v.ROOT))
# Relationship writer, Vault parent, separate childVaultAddresses serializer, visit_map
REGIONS = [
    ((0x293c870, 0x28b9990, 0x2768e70), (0x293f740, 0x28b9e30, 0x27690d0), 0x2862730),
    ((0x44f5fb0, 0x44a6a20, 0x46d8280), (0x44f8060, 0x44a66f0, 0x46d80d0), 0x4444750),
    ((0x4e0e590, 0x4d7e5d0, 0x53cdc20), (0x4e0cbf0, 0x4d7ee30, 0x53cde80), 0x4d623a0),
]


def build(out):
    release = out/'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for p in sorted((release/'deps').glob(v.BIN_NAME+'-*.rcgu.o')):
        obj = p.read_bytes()
        if p.name.endswith('.rcgu.o.rcgu.o') or not obj.startswith(b'\x7fELF'):
            continue
        for name, body, slots in v.object_relocated_functions(obj):
            funcs[name] = body, slots
    exe = release/v.BIN_NAME
    data = exe.read_bytes()
    fdes = extents(data)
    result = {}
    with exe.open('rb') as stream:
        tab = ELFFile(stream).get_section_by_name('.symtab')
        for n in (1882, 798):
            name, = [s for s,(b,_) in funcs.items() if len(b) == n and 'serialize_field' in s]
            b, rs = funcs[name]
            sym, = tab.get_symbol_by_name(name)
            a = sym['st_value']
            row = fdes[a]
            if not (sym['st_size'] == row['end']-a == n and row['lsda'] is None):
                raise AssertionError()
            if not (v.bp.compare(b, v.va_bytes(data,a,n), rs)['relocation_qualified']):
                raise AssertionError()
            helpers = {r['symbol']: funcs[r['symbol'].removeprefix('.text.')] for r in rs if r['kind']==4}
            result[n] = name,b,rs,helpers,(row,frame(data,row,'cie'),frame(data,row,'fde'))
    return result


def encoders(data, fdes):
    packet = HERE.parent/'RE-002-node115-rmp-encode-link'
    doc = json.loads((packet/'linked-comparison.json').read_bytes())
    if not (doc['target_sha256'] == v.TARGET_SHA256):
        raise AssertionError()
    blob = (packet/'linked-code.bin').read_bytes()
    results = {}
    for row in doc['records']:
        for role in ('write_map_len', 'write_array_len', 'write_str'):
            if role not in row['symbol']:
                continue
            a = int(row['id'].split('-')[-1],16)
            n, pos = row['length'], row['offset']
            code = blob[pos:pos+n]
            if not (v.sha(code) == row['sha256'] and fdes[a]['end'] == a+n):
                raise AssertionError()
            if not (code == v.va_bytes(data,a,n)):
                raise AssertionError()
            results[a] = (role, n)
    return results


def predict(data, fdes, builds, region, ro):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    enc = encoders(data, fdes)
    owned, borrowed, visitor = region

    def size(a):
        return fdes[a]['end']-a

    def decode(a):
        if not (all(a != t[0] for x,y,_ in REGIONS for t in (x,y))):
            raise AssertionError()
        ins = list(cs.disasm(v.va_bytes(data,a,size(a)),a))
        if not (ins[-1].address+ins[-1].size == a+size(a)):
            raise AssertionError()
        return ins

    def calls(a):
        return [(i.address,i.operands[0].imm) for i in decode(a)
                if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]

    def one(a, test):
        hit, = {d for _,d in calls(a) if test(d)}
        return hit

    def literal(key):
        d, = {i.address+i.size+i.disp for i in decode(visitor)
              if i.mnemonic == 'lea' and 'rip' in i.op_str
              and v.va_bytes(data,i.address+i.size+i.disp,len(key)) == key}
        return d

    if not (size(visitor) == 2786):
        raise AssertionError()
    tag = b'VaultRelationship'
    anchor = literal(tag+b'normalchildparent') + len(tag)
    keys = {'type':literal(b'type'), 'data':literal(b'data'), 'normal':anchor,
            'child':anchor+6, 'parent':anchor+11}
    candidates = {}
    for key,pattern in [('relationship', b'relationshipalways_close_on_withdraw'),
                        ('childAddresses', b'childAddresses')]:
        candidates[key] = [ro[0]+m.start() for m in re.finditer(pattern,ro[1])]
        keys[key] = prior['nearest'](candidates[key],anchor)
    if not (size(owned[2]) == 596 and size(borrowed[2]) == 426):
        raise AssertionError()
    maps = {}
    for role in ('write_map_len','write_array_len'):
        direct = one(borrowed[2],lambda d: enc.get(d, ('',))[0] == role)
        if not (size(direct) in (713,735)):
            raise AssertionError()
        maps[role] = (prior['nearest']([a for a in enc if enc[a] == (role,291)], direct),direct)
    result = {}
    for mode,(a,parent,other) in enumerate((owned,borrowed)):
        n = (1882,798)[mode]
        if not (size(a) == n):
            raise AssertionError()
        site, = [p for p,d in calls(parent) if d == a]
        places = {key:pair[mode] for key,pair in maps.items()}
        places['write_str'] = one(other,lambda d: enc.get(d, ('',))[0] == 'write_str')
        places['collect_seq'] = seq = one(other,lambda d: size(d) in (692,701))
        if not mode:
            places['do_reserve_and_handle'] = one(other,lambda d: size(d) == 142)
        if not ({places['write_array_len'],places['write_str']} <= set(dict(calls(seq)).values())):
            raise AssertionError()
        ds = []
        for r in builds[n][2]:
            if r['kind'] == 2:
                ds.append(keys[bytes.fromhex(r['rodata_bytes']).decode()])
            else:
                dest, = [d for name,d in places.items() if name in r['symbol']]
                ds.append(dest)
        result[a] = dict(parent=parent, site=site, visitor=visitor, keys=keys, options=candidates,
                         sibling=other, sibling_calls=calls(other), places=places,
                         collector_calls=calls(seq), destinations=ds)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--register',action='store_true')
    args = parser.parse_args()
    data = v.load_target()
    fdes = extents(data)
    with v.TARGET.open('rb') as stream:
        sec = ELFFile(stream).get_section_by_name('.rodata')
        ro = sec['sh_addr'],sec.data()
    print(v.TARGET_SHA256)
    builds = build(args.dirs[0])
    if not (args.dirs[0].resolve() != args.dirs[1].resolve() and builds == build(args.dirs[1])):
        raise AssertionError()
    blind = bytearray(data)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    for i,n in enumerate((1882,798)):
        _,body,slots,_,_ = builds[n]
        hits = v.masked_hits(data,body,slots)
        if not (hits == [region[i][0] for region in REGIONS]):
            raise AssertionError()
        print(n,v.sha(body),len(slots),[hex(a) for a in hits])
        for a in hits:
            for s in slots:
                pos = base+a+s['offset']
                if not (blind[pos:pos+4] != bytes(4)):
                    raise AssertionError()
                blind[pos:pos+4] = bytes(4)
    dep = HERE.parent/'RE-001-i3925-vaults-btreeset-collect-seq'
    doc = json.loads((dep/'records.json').read_bytes())
    if not (doc['target_sha256'] == v.TARGET_SHA256):
        raise AssertionError()
    rust = (dep/'bodies.bin').read_bytes()[:701]
    template = doc['records'][0]
    if not (v.sha(rust) == template['body_sha256']):
        raise AssertionError()
    twins = v.masked_hits(data,rust,template['relocations'])
    if not (twins == sorted(r['start'] for r in doc['records']) and len(twins) == 6):
        raise AssertionError()
    bodies, rows = b'', []
    for region in REGIONS:
        predictions = predict(blind,fdes,builds,region,ro)
        if not (predictions == predict(data,fdes,builds,region,ro)):
            raise AssertionError()
        for a,proof in predictions.items():
            n = fdes[a]['end']-a
            name,body,slots,helpers,frames = builds[n]
            dests = proof.pop('destinations')
            code,row = prior['measure'](data,fdes,a,body,slots,dests,frames)
            seq = proof['places']['collect_seq']
            if n == 1882 and fdes[seq]['end']-seq == 701:
                if not (seq in twins):
                    raise AssertionError()
                pos, = [s['offset'] for s in slots if 'collect_seq' in s['symbol']]
                wrong = [t for t in twins if t != seq]
                for twin in wrong:
                    bad = bytearray(code)
                    bad[pos:pos+4] = (twin-a-pos-4).to_bytes(4,'little',signed=True)
                    if not (bad != v.va_bytes(data,a,n)):
                        raise AssertionError()
                    if not (v.bp.compare(bytes(bad),code,slots)['relocation_qualified']):
                        raise AssertionError()
                proof['rejected_collectors'] = wrong
                print('raw rejects all five alternative masked twins for',hex(seq))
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
    if not (len({r['start'] for r in rows}) == 6 and len(bodies) == 8040):
        raise AssertionError()
    print('two builds, unchanged predictions with zeroed operands',
          sum(len(r['slots']) for r in rows),'slots',len(bodies),'bytes')
    files = {'bodies.bin':bodies, 'records.json':(json.dumps(
        dict(target_sha256=v.TARGET_SHA256,records=rows),indent=1)+'\n').encode()}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        if not ((HERE/path).read_bytes() == b):
            raise AssertionError()
    windows = reg.load()['windows']
    changes = []
    for row in rows:
        old, = [w for w in windows if w['target']=='node115' and w['start']==row['start']]
        if old['evidence'] == PACKET+'/records.json':
            old = old['prior_candidate']
        if not (old['component']=='vaults' and old['end']==row['end']):
            raise AssertionError()
        if not (old['source']['body_sha256']==row['object_sha256']):
            raise AssertionError()
        if not (old['target_body_sha256']==row['sha256']):
            raise AssertionError()
        new = dict(old,prior_candidate=old,evidence=PACKET+'/records.json',
            boundary_basis='Complete node #115 .text FDE, two Rust builds, independent caller and decoder references, CIE and rebased FDE equal',
            source=dict(path=PACKET+'/bodies.bin',encoding='binary',offset=row['offset'],body_sha256=row['sha256']))
        del new['relocations']
        changes.append(new)
    if args.register:
        reg.replace_windows(changes,evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()
