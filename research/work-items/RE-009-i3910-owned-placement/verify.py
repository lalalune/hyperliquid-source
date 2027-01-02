"""From repository root. Read-only by default. No target executable is run."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

import capstone
import elftools

from compiler import DROP, REGISTRY, SPECS, check, digest, word
from items import items
from locate import CODE, HERE, ROOT, SHA, Outside, dispatch, file_offset, helpers
from locate import instruction_fields, parse_image, read_body
from registration import REG, RELEASE, STRICT, incoming, reg_role, registry_code, registry_data, select_guard
from roles import role
from unwind import place_frames

ALL = CODE | REG
SPECS_ALL = SPECS+(DROP,)+REGISTRY
STARTS = list(ALL)


def read_json(path):
    return json.loads(path.read_text())


def validate_objects(rows):
    for row,(name,token,n) in zip(rows,SPECS_ALL,strict=True):
        body = bytes.fromhex(row['text'])
        check(len(body) == n and row['name'] == name and token in row['symbol'] and
              digest(body) == row['sha256'], 'compiler function')
        check(row['linked'] == (name in ('app','evm-hub-owners')),'producer kind')
    names = {r['symbol'] for row in rows[-3:] for r in row['relas'] if '5NAMES' in r['symbol']}
    check(len(names)==1,'one shared registration cell')


def place_body(index,row,start,code,slots,data):
    body = bytearray.fromhex(row['text'])
    decoded = {at-start:i for at,dest,i in instruction_fields(bytes(body),start)}
    check(sorted(decoded) == [r['offset'] for r in row['relas']], ('RELA census',row['name']))
    fields = []
    for rel in row['relas']:
        key = role(index,rel) if index < len(CODE) else reg_role(index-len(CODE),rel)
        kind,pos,sym = rel['kind'],rel['offset'],rel['symbol']
        check(kind in (2,4,9) and (kind == 4) == (decoded[pos].bytes[0] == 0xe8),
              ('invalid instruction',key))
        if kind == 9:
            table,scope = slots,'got'
        elif key in code:
            table,scope = code,'code'
        else:
            table,scope = data,'data'
        addend = rel['addend']
        item = row['linked'] and sym in ('.text','.rodata','.data.rel.ro')
        # ld --emit-relocs folds the item offset into the section
        # addend. Place the item itself, retaining the RELA in objects.
        if item:
            addend = -4
        dest = table[key]+addend+4
        disp = dest-(start+pos+4)
        check(row['linked'] or word(body,pos)==0,'unlinked placeholder')
        struct.pack_into('<i',body,pos,disp)
        fields.append(dict(offset=pos,kind=kind,addend=rel['addend'],section_item=item,
                           role=scope+'.'+key,destination=hex(dest),displacement=disp))
    check([(p-start,hex(d)) for p,d,i in instruction_fields(bytes(body),start)] ==
          [(f['offset'],f['destination']) for f in fields], 'placed instruction decode')
    return bytes(body),fields


def validate_data(img,rows,built):
    # Rustc often exports local strings and vtable words directly. Validate
    # each available object payload before comparing any measured text.
    counts = Counter()
    for row,(_,fields) in zip(rows,built,strict=True):
        for rel,field in zip(row['relas'],fields,strict=True):
            name = field['role']
            if not name.startswith('data.'):
                continue
            selected = img.predictions[name]
            va = int(selected['va'],16)
            if 'bytes' in rel:
                b = bytes.fromhex(rel['bytes'])
                check(b == img.read(va,len(b)),('literal',name))
                counts['literals'] += 1
            elif 'table' in rel:
                b = bytes.fromhex(rel['table'])
                cells = [at for at,_ in rel['entries']]
                if len(b) == 24:
                    # The independently authored panic sites need not have
                    # the target's path or line. The sysroot locations do.
                    ptr,size,line,column = struct.unpack('<QQII',b)
                    check((ptr,cells)==(0,[0]) and size and line and column,
                          ('compiler Location',name))
                    check(va in img.dynamic and img.read(va+16,8) ==
                          struct.pack('<II',selected['line'],selected['column']),
                          ('target Location',name))
                    if name.endswith(('_once','_fmt_location')):
                        check(img.read(va,24)==b,('sysroot Location',name))
                        counts['sysroot locations'] += 1
                    else:
                        counts['translated locations'] += 1
                else:
                    check(img.read(va,len(b))==b and
                          cells == [m[0] for m in selected['members']],('trait table',name))
                    counts['vtables'] += 1
            else:
                counts['symbol or section only'] += 1
    return counts


def plan(img,rows,code,slots,data):
    validate_objects(rows)
    built = [place_body(i,r,a,code,slots,data) for i,(r,a) in enumerate(zip(rows,ALL,strict=True))]
    evidence = validate_data(img,rows,built)
    frames = place_frames(img,code,rows,STARTS)
    return built,frames,evidence


def equal(expected,actual):
    check(len(expected)==len(actual) and actual==expected,'unequal bytes')


def must_fail(func,*args):
    try:
        func(*args)
    except (ValueError,KeyError):
        return
    raise ValueError('accepted invalid control')


def mutations(expected,actual):
    equal(expected,actual)
    mutant = bytearray(actual)
    for i in range(len(actual)):
        mutant[i] ^= 1
        must_fail(equal,expected,mutant)
        mutant[i] ^= 1
    must_fail(equal,expected,actual[:-1])
    return len(actual)


def differences(a,b):
    check(len(a)==len(b),'size')
    return [i for i,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y]


def prior(a,placed,fields,entry):
    old = read_body(entry['source'],len(placed))
    ptr = entry['residual']
    rest = read_json(ROOT/ptr['path'])
    for item in ptr['pointer']:
        rest = rest[item]
    masks = {r['offset']:r.get('width',4) for r in rest}
    decoded = {r['offset']:r for r in fields}
    check(len(masks)==len(rest) and masks.keys()<=decoded.keys(),('prior fields',hex(a)))
    for r in rest:
        at = r['offset']
        check(masks[at]==4 and r.get('kind',r.get('type')) == decoded[at]['kind'],'prior kind')
    changed = differences(old,placed)
    check(set(changed) <= {p+j for p in masks for j in range(4)},('regression',hex(a)))
    return dict(id=entry['id'],raw_equal=len(placed)-len(changed),changed=changed,
                previously_placed=len(fields)-len(masks),held_out_offsets=sorted(masks))


def lifetime(built,frames):
    # Verify the landing pad chain with instruction offsets. A call-site
    # range does not include the first byte following the call.
    for index,offset,key,pad in (
        (0,450,'got.acquire',1370), (0,1343,'got.handle_alloc_error',1349),
        (0,1358,'code.owner_inner_drop',1364), (8,52,'got.release',200),
        (8,147,'got.futex_call',156), (8,188,'code.registration_drop',194),
        (9,152,'code.insert',394), (10,113,'code.remove',273),
    ):
        addr = STARTS[index]
        body,fields = built[index]
        binding, = [f for f in fields if f['offset']==offset]
        site, = [ins for p,d,ins in instruction_fields(body,0) if p==offset]
        check(binding['role']==key and site.mnemonic=='call','lifetime instruction')
        handlers = [target for begin,n,target,action in frames[addr]['call_sites']
                    if begin <= site.address < begin+n]
        check(handlers == [pad],('lifetime landing pad',key,site.address,handlers))


def disassembly(built):
    lines = ['start\tfield_offset\tpc\tbytes\tinstruction\trole\tdestination']
    for addr,(body,fields) in zip(ALL,built,strict=True):
        for (p,d,ins),label in zip(instruction_fields(body,addr),fields,strict=True):
            cols = [hex(addr),str(p-addr),hex(ins.address),ins.bytes.hex(),
                    f'{ins.mnemonic} {ins.op_str}',label['role'],hex(d)]
            lines.append('\t'.join(cols))
    return ('\n'.join(lines)+'\n').encode()


def controls(img,rows,built,code,slots,data,fr):
    # Falsify disjoint bindings, independent of the artifact digest.
    for addr,n in ALL.items():
        must_fail(img.read,addr,n)
    for idx,key,wrong in ((0,'acquire','release'),(8,'release','acquire'),
                          (7,'dir_arc_release','cache_arc_release'),(9,'lock','unlock')):
        bad = slots | {key:slots[wrong]}
        changed,_ = place_body(idx,rows[idx],STARTS[idx],code,bad,data)
        must_fail(equal,built[idx][0],changed)
    for idx,key,delta in ((0,'checkpoint',-1),(3,'evm_error_table',8),(7,'null_handle',1),
                          (10,'names',8)):
        bad = data | {key:data[key]+delta}
        changed,_ = place_body(idx,rows[idx],STARTS[idx],code,slots,bad)
        must_fail(equal,built[idx][0],changed)
    for idx in (0,8,9,10,11):
        row = rows[idx]
        bad = row | {'relas':row['relas'][1:]}
        must_fail(place_body,idx,bad,STARTS[idx],code,slots,data)
    for index,at,attribute in ((0,203,'bytes'),(3,831,'table'),(1,479,'table')):
        bad = list(rows)
        bad[index] = dict(rows[index],relas=[dict(x) for x in rows[index]['relas']])
        field, = [r for r in bad[index]['relas'] if r['offset']==at]
        changed = bytearray.fromhex(field[attribute])
        changed[-1] ^= 1
        field[attribute] = changed.hex()
        must_fail(validate_data,img,bad,built)
    print('Rejected corrupted pattern, RocksDB error vtable and sysroot Once location')
    lifetime(built,fr)
    owner = STARTS[8]
    bad = fr | {owner:fr[owner] | {'call_sites':fr[owner]['call_sites'][1:]}}
    must_fail(lifetime,built,bad)
    print('Checked 8 cleanup edges. Rejected missing release landing pad,')
    print('12 held-out reads, 4 slot swaps, 4 data shifts and 5 missing RELAs')


def audit(raw,img,rows,built,frames):
    baseline = read_json(HERE/'prior.json')
    result = []
    placed = bytearray()
    flips = Counter()
    for i,(a,n) in enumerate(ALL.items()):
        row = rows[i]
        original = bytes.fromhex(row['text'])
        body,fields = built[i]
        pos = file_offset(img.segments,a,n)
        target = raw[pos:pos+n]
        flips['text'] += mutations(body,target)
        diff = differences(original,target)
        check(set(diff) <= {f['offset']+j for f in fields for j in range(4)},'non-field byte')
        for field in fields:
            at = field['offset']
            field['target_displacement'] = word(target,at)
            check(field['displacement']==field['target_displacement'],'PC-relative mismatch')
        old = prior(a,body,fields,baseline[hex(a)]) if hex(a) in baseline else None
        fr = frames[a]
        observed = img.frames[a]
        for key in ('cie','fde','lsda'):
            b = bytes.fromhex(fr[key])
            va = fr[key+'_va']
            check(va==(observed[key] or 0),('unwind address',hex(a),key))
            if b:
                flips[key] += mutations(b,img.read(va,len(b)))
        out = dict(start=a,end=a+n,producer=i,raw_sha256=digest(original),
                   raw_equal=n-len(diff),raw_difference_offsets=diff,prior=old,
                   source_offset=len(placed),source_size=n,source_body_sha256=digest(body),
                   target_body_sha256=digest(target),placed_equal=n,fields=fields,
                   relocations=[],unwind=fr)
        result.append(out)
        placed.extend(body)
        print(f'{a:#x} {n} B raw {n-len(diff)} prior {old["raw_equal"] if old else "-"} '
              f'placed {n} fields {len(fields)} remaining 0 '
              f'CIE/FDE/LSDA '+'/'.join(str(len(fr[k])//2) for k in ('cie','fde','lsda')))
    summary = {}
    for name,group in (('owned',result[:8]),('rust_core',result[8:9]),('foundation',result[9:])):
        stats = {k:sum(r[k] for r in group) for k in ('source_size','raw_equal','placed_equal')}
        stats.update(fields=sum(len(r['fields']) for r in group),
                     prior_equal=sum(r['prior']['raw_equal'] for r in group if r['prior']),
                     prior_pending=sum(len(r['prior']['held_out_offsets']) for r in group if r['prior']))
        print(name,stats)
        summary[name] = stats
    print('Rejected low-bit flips at every byte and all end truncations',dict(flips))
    return dict(schema_version=1,target='node115',target_sha256=SHA,summary=summary,
                placed_sha256=digest(placed),records=result,predictions=img.predictions,
                disjoint_operands=img.edges),bytes(placed)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--registry',type=Path)
    args = parser.parse_args()
    print('Capstone',capstone.__version__,'pyelftools',elftools.__version__)
    raw,elf,frames = parse_image()
    print('Linux x86-64 #115',digest(raw))
    check(elf.get_section_by_name('.bss')['sh_type']=='SHT_NOBITS','registry storage')
    img = Outside(raw,elf,frames,extra={STRICT:REG[STRICT],RELEASE:REG[RELEASE]})
    guard = select_guard(img)
    code = helpers(img) | {'guard':guard}
    registry_code(img,code)
    slots = dispatch(img,code)
    data = items(img,code,slots)
    registry_data(img,code,slots,data)
    incoming(img,code)
    print('Disjoint bindings',len(code),'code',len(slots),'slots',len(data),'data')
    registry = read_json(HERE/'registry.json')
    rows = read_json(HERE/'objects.json')+registry
    built,fr,evidence = plan(img,rows,code,slots,data)
    print('Compiler data references',dict(evidence))
    for path,reg in [(HERE/'objects-b.json',HERE/'registry.json')]+(
            [(args.objects or HERE/'objects.json',args.registry or HERE/'registry.json')]
            if args.objects or args.registry else []):
        other = read_json(path)+read_json(reg)
        check([r['text'] for r in rows]==[r['text'] for r in other], 'producer bytes')
        check(plan(img,other,code,slots,data)==(built,fr,evidence),'repeat producers')
        print('Repeat source bytes, bindings and placed unwind agree',path.name,reg.name)
    controls(img,rows,built,code,slots,data,fr)
    report,placed = audit(raw,img,rows,built,fr)
    for path,blob in ((HERE/'placed.bin',placed),
                      (HERE/'disassembly.tsv',disassembly(built)),
                      (HERE/'records.json',(json.dumps(report,sort_keys=True,indent=2)+'\n').encode())):
        if args.write:
            path.write_bytes(blob)
        else:
            equal(path.read_bytes(),blob)
        print(path.name,len(blob),digest(blob))


if __name__ == '__main__':
    main()
