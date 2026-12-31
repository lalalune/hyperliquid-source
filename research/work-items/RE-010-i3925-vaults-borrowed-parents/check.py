"""RE-010 #3925. Rebuild and place three borrowed Vault writers."""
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
# Parent, JSON pretty writer, borrowed user-state record, caller.
REGIONS = [(0x28b9e30, 0x28ba160, 0x28baef0, 0x2216070),
           (0x44a66f0, 0x44a6320, 0x44a7470, 0x4180260),
           (0x4d7ee30, 0x4d7ea60, 0x4d7f3b0, 0x52d78b0)]


def build(out, n, part=v.SYMBOL_PART):
    release = out/'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for p in sorted((release/'deps').glob(v.BIN_NAME+'-*.rcgu.o')):
        obj = p.read_bytes()
        if not p.name.endswith('.rcgu.o.rcgu.o') and obj.startswith(b'\x7fELF'):
            for name, body, slots in v.object_relocated_functions(obj):
                funcs[name] = body, slots
    name, = [s for s,(b,_) in funcs.items() if len(b) == n and part in s]
    b, rs = funcs[name]
    exe = release/v.BIN_NAME
    data = exe.read_bytes()
    fdes = extents(data)
    with exe.open('rb') as stream:
        tab = ELFFile(stream).get_section_by_name('.symtab')
        sym, = tab.get_symbol_by_name(name)
        a = sym['st_value']
        row = fdes[a]
        assert sym['st_size'] == row['end']-a == n and row['lsda'] is None
        assert v.bp.compare(b, v.va_bytes(data,a,n), rs)['relocation_qualified']
        for r in rs:
            if r['kind']==2 and not r['rodata_bytes']:
                lit, = tab.get_symbol_by_name(r['symbol'])
                assert lit['st_size']==4 and n in (808,643)
                r['rodata_bytes'] = v.va_bytes(data,lit['st_value'],4).hex()
    helpers = {r['symbol']: funcs[r['symbol'].removeprefix('.text.')] for r in rs if r['kind']==4}
    return name,b,rs,helpers,(row,frame(data,row,'cie'),frame(data,row,'fde'))


def predict(data, fdes, region, slots, helpers):
    a, pretty, record, caller = region
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True

    def size(p):
        return fdes[p]['end']-p

    def decode(p):
        assert p not in {row[0] for row in REGIONS}
        return cs.disasm(v.va_bytes(data,p,size(p)),p)

    def calls(p):
        return [(i.address,i.operands[0].imm) for i in decode(p)
                if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM]

    site, = [p for p,d in calls(caller) if d==a]
    rc = calls(record)
    map_len, array_len = [d for _,d in rc[:2]]
    assert map_len != array_len and size(map_len)==size(array_len) in (713,735)
    string, = {d for _,d in rc if size(d) in (1184,1270,1201)}
    time, = {d for _,d in rc if size(d) in (172,337)}
    roles = dict(write_map_len=map_len,write_array_len=array_len,write_str=string,
                 write_time=time,collect_str=time)
    builder, = [p for p in fdes if size(p)==656 and
                {map_len,array_len,string} <= set(dict(calls(p)).values()) and
                any(i.mnemonic=='lea' and 'rip' in i.op_str and
                    v.va_bytes(data,i.address+i.size+i.disp,7)==b'builder' for i in decode(p))]
    (builder_site, address), = [(p,d) for p,d in calls(builder) if size(d)==114]
    choices, selected = {}, {}
    for sym,(h,rs) in helpers.items():
        direct = [d for role,d in roles.items() if role in sym]
        if direct:
            selected[sym], = direct
            continue
        hits = v.masked_hits(data,h,rs)
        assert hits and all(size(p)==len(h) for p in hits)
        candidates = [p for p in hits if string in dict(calls(p)).values()]
        if 'H160' in sym:
            assert address in candidates
            selected[sym] = address
        else:
            selected[sym] = prior['nearest'](candidates,a)
        choices[sym] = dict(hits=hits, same_string=candidates, chosen=selected[sym])
    literals, dests = {}, []
    for r in slots:
        if r['kind']==4:
            dests.append(selected[r['symbol']])
            continue
        key = bytes.fromhex(r['rodata_bytes'])
        src = record if key==b'Time' else pretty
        refs = [(i.address,i.address+i.size+i.disp) for i in decode(src)
               if i.mnemonic=='lea' and 'rip' in i.op_str
               and v.va_bytes(data,i.address+i.size+i.disp,len(key))==key
               and (key!=b'leader' or v.va_bytes(data,i.address+i.size+i.disp+6,11)==b'user_states')]
        d, = {q for _,q in refs}
        p = refs[0][0]
        literals[key.decode()] = [p,d]
        dests.append(d)
    return dict(builder=builder, builder_site=builder_site, address=address, caller=caller,site=site,pretty=pretty,record=record,record_calls=rc,
                literals=literals,choices=list(choices.values()),destinations=dests)


def stable(doc):
    # A path dependency changes absolute source frame coordinates and symbol suffixes.
    for r in doc['records']:
        for item in [r,*r['slots']]:
            item['symbol'] = re.sub('[a-f0-9]{16,32}', '<crate-hash>', item['symbol'])
        r['unwind'].pop('source')
        r['unwind'].pop('source_fde')
    return doc


def compare(packet,regions,part,predictor,total):
    packet_path = str(packet.relative_to(v.ROOT))
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=6, type=Path)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--register',action='store_true')
    args = parser.parse_args()
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256)
    blind = bytearray(data)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    builds = {}
    assert len({p.resolve() for p in args.dirs})==6
    for (a,*_),first,second in zip(regions,args.dirs[::2],args.dirs[1::2],strict=True):
        n = fdes[a]['end']-a
        builds[a] = build(first,n,part)
        assert builds[a] == build(second,n,part)
        _,body,slots,_,_ = builds[a]
        assert v.masked_hits(data,body,slots)==[a]
        print(n,v.sha(body),len(slots),hex(a))
        for s in slots:
            pos = base+a+s['offset']
            assert blind[pos:pos+4] != bytes(4)
            blind[pos:pos+4] = bytes(4)
    bodies, rows = b'', []
    for region in regions:
        a = region[0]
        name,body,slots,helpers,frames = builds[a]
        proof = predictor(blind,fdes,region,slots,helpers)
        assert proof == predictor(data,fdes,region,slots,helpers)
        dests = proof.pop('destinations')
        code,row = prior['measure'](data,fdes,a,body,slots,dests,frames)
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
    assert len({r['start'] for r in rows}) == 3 and len(bodies) == total
    print('two builds, unchanged predictions with zeroed operands',
          sum(len(r['slots']) for r in rows),'slots',len(bodies),'bytes')
    files = {'bodies.bin':bodies, 'records.json':(json.dumps(
        dict(target_sha256=v.TARGET_SHA256,records=rows),indent=1, sort_keys=True)+'\n').encode()}
    for path,b in files.items():
        if args.write:
            (packet/path).write_bytes(b)
        if path.endswith(".json"):
            assert stable(json.loads((packet/path).read_bytes())) == stable(json.loads(b))
        else:
            assert (packet/path).read_bytes() == b
    windows = reg.load()['windows']
    changes = []
    for row in rows:
        old, = [w for w in windows if w['target']=='node115' and w['start']==row['start']]
        if old['evidence'] == packet_path+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and old['end']==row['end']
        assert old['source']['body_sha256']==row['object_sha256']
        assert old['target_body_sha256']==row['sha256']
        new = dict(old,prior_candidate=old,evidence=packet_path+'/records.json',
            boundary_basis='Complete node #115 .text FDE, two Rust builds, JSON keys, record and field xrefs, CIE and rebased FDE equal',
            source=dict(path=packet_path+'/bodies.bin',encoding='binary',offset=row['offset'],body_sha256=row['sha256']))
        del new['relocations']
        changes.append(new)
    if args.register:
        reg.replace_windows(changes,evidence={packet_path+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    compare(HERE, REGIONS, v.SYMBOL_PART, predict, 2452)
