"""RE-001. Critical-message occurrence table and hash callback on node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
tracking = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lazy-count/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields, destination = (tracking[k] for k in ('read', 'fields', 'destination'))
INIT, COUNT, GROW, HASH = 0x1511b10, 0x1545390, 0x15585c0, 0x155b700
# Clock, source location, captures, lock, hour, equality, insertion, reset, growth.
SITES = {
    0x150b342: '488dbc24e4000000ff154056fd04',
    0x150b461: '488b8424100100000f10008b40100f1184242001000089842430010000',
    0x150b48a: '488b84243001000048894424200f108424200100000f294424108b8424ec00000089842480000000488b8424e40000004889442478',
    0x15453a1: '488b1f488b470848894424104c8b67104d8d6c2448b10131c0f0410fb04c24480f85670400004d8d74245049837c2450007529488dbc249800000041ff1424',
    0x15453fd: '488b7c2410ff1550bbf9044189c24c8b3b4c8b5b08488b5b100fb6e8',
    0x15455b6: '488b1d3ba4f904',
    0x154561f: '43394423e075354d01dc488b44240849394424d87526498b7c24d04c89fe488b5424084489d54d89ddffd34d89eb4189ea85c0750745385424e87461',
    0x1545759: '4d897c13d0488b74240849897413d8488b74241849897413e0488b74245849897413e841894413f049c74413f800000000',
    0x15457a8: '41394424f00f8420ffffff41894424f049c74424f800000000ba0100000049895424f831c9b001f0410fb04d00757b31c0',
    0x154589d: 'ff15bdb6f904',
    0x1558648: '488d15b1300000488d742450b9300000004531c0e88fa7feff',
}


def context(im):
    info = tracking['owner'](im)
    refs = im.relative()
    require(refs[0x64e0990] == 0x1629690 and refs[0x64e0f60] == GROW, 'clock and growth')
    require(tracking['entry']['liner']['imports'](im)[0x64df9f8] == 'bcmp', 'file equality')
    for pc, h in SITES.items():
        require(read(im, pc, len(h)//2).hex() == h, hex(pc))
        owner = 0x150b310 if pc < COUNT else COUNT if pc < GROW else GROW
        require(im.fde(pc)[0] == owner, 'outside owner')
    return info


def empty_table(im, obj, sec, linked, masks):
    # Both SIMD loads refer to one 32-byte, initially empty HashMap.
    data_section = None
    for field, op, expected in zip(masks, obj.operands(sec), [0x63fc210, 0x63fc200], strict=True):
        pos, kind, add, (_, table, base) = op
        require(kind == 2 and base == 0 and add+4 == expected-0x63fc200 and
                destination(INIT, linked, field) == expected, 'load binding')
        if data_section is not None:
            require(table == data_section, 'different constants')
        data_section = table
        changed = bytearray(linked)
        changed[pos] ^= 1
        require(destination(INIT, changed, field) != expected, 'load redirect')
    require(read(im,0x63fc200,32) == obj.data[table] == bytes(32), 'initial fields')
    (operand,) = obj.operands(table)
    pos, kind, add, (_, ro, base) = operand
    require((pos,kind) == (0,1) and im.relative()[0x63fc200] == 0x450150 and
            obj.data[ro][base+add:base+add+16] == read(im,0x450150,16) == b'\xff'*16,
            'empty control group')
    return dict(loads=[0x63fc210,0x63fc200], control=0x450150, offset=base+add)


EXPECTED_VALIDATION_TXT_SHA256 = '40c5eb7e12ef5857b889bcd468c05b1e944fe79f932ce2c6c3ef8824f53c2d0b'

def validation_txt_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_VALIDATION_TXT_SHA256 else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt', 'rb').read()):
        raise AssertionError('validation.txt exact mismatch')
    info = context(im)
    idx,_ = tracking['worker']['release']['inputs'](directory)
    init, = [n for n in idx if '6driver4init17' in n]
    operation, = [n for n in idx if '6driver5count17' in n]
    b,s = idx[operation]
    growth, = [key for _,k,d,(key,_,_) in b.operands(s)
               if k == 9 and d == -4 and '14reserve_rehash17' in key]
    b,s = idx[growth]
    callback, = [key.removeprefix('.text.') for _,k,d,(key,_,_) in b.operands(s)
                 if k == 2 and d == -4 and 'reserve_rehash28_' in key]
    rows, raw, negatives = [], bytearray(), {}
    for a,n,label,dep in [(INIT,init,'critical message count table initializer',None),
                          (HASH,callback,'critical message count rehash callback','rust-std')]:
        b,s = idx[n]
        data = b.data[s]
        end = im.exact_fde(a)[1]
        linked = read(im,a,end-a)
        masks = fields(b,s)
        metrics = compare(data,linked,masks)
        require(metrics['relocation_qualified'],hex(a))
        if a == INIT:
            binding = empty_table(im,b,s,linked,masks)
            controls = (0,4,10,14,23)
        else:
            require(data == linked and not masks and len(data)==418, 'raw callback')
            binding = dict(parent=GROW, site=0x1558648)
            controls = (0,16,0x155b82c-HASH,0x155b850-HASH,0x155b85e-HASH)
        for pos in controls:
            broken = bytearray(linked)
            broken[pos] ^= 1
            require(not compare(data,broken,masks)['relocation_qualified'], 'changed body')
        rows.append(dict(start=a,end=end,symbol=n,method=label,dependency=dep,
                         source_offset=len(raw),target_body_sha256=digest(linked),
                         source_body_sha256=digest(data),relocations=masks,comparison=metrics,
                         binding=binding,controls=controls))
        raw.extend(data)
    for a,n in [(COUNT,operation),(GROW,growth)]:
        b,s = idx[n]
        linked = read(im,a,im.exact_fde(a)[1]-a)
        require(len(b.data[s]) != len(linked),'review extent')
        negatives[hex(a)] = dict(symbol=n,source_hex=b.data[s].hex(),relocations=fields(b,s),
                                 target_body_sha256=digest(linked),target_size=len(linked))
        print(f'{a:#x} {len(b.data[s])} versus {len(linked)}, excluded')
    print('Rejected ten instruction changes and both table redirects.')
    print(summarize([r['comparison'] for r in rows]))
    return dict(target_sha256=SHA256,owner=info,records=rows,negative=negatives,
                sites={hex(pc):h for pc,h in SITES.items()}),raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    doc,code = verify(load_image(),args.directory)
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content,f'changed {filename}')
