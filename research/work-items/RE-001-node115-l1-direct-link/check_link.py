"""RE-001 #3929. Compare the direct linked-user handler without placing operands."""
import json
import sys
from io import BytesIO
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-envelope'))
from verify import own, check, sha, extract, cfi, symbols, section, data, dest, refs, ELFFile, compare, u32

START, END, ROUTER, CALL = 0x2cfe960, 0x2cfec20, 0x2bdbaa0, 0x2bdc5ef
TEXT = b'Trading user is not linked to this user.'
BINDINGS = [
    ('search_tree',4,0x35bdc20), ('binary_search_by',4,0x4559130),
    ('_rjem_malloc',9,0x64df480), ('.rodata',2,0x6167e7), ('.rodata',2,0x6167d7),
    ('memcmp',9,0x64dfb50), ('insert_entry',4,0x26dc590), ('handle_error',9,0x64df498),
]


def function(run):
    found = []
    for path in sorted((ROOT/'work/l1-direct-link'/run).glob('probe.*.rcgu.o')):
        raw = path.read_bytes()
        if raw.startswith(b'\x7fELF') and b'5probe6linked17h' in raw:
            obj = ELFFile(BytesIO(raw))
            found.extend((obj,s) for s in symbols(obj).iter_symbols()
                         if '5probe6linked17h' in s.name and s['st_size'])
    result, = found
    return result


def probe(run, im, fdes, target):
    obj, sym = function(run)
    body, rels = extract(obj,sym)
    result = dict(symbol=sym.name, start=START, end=END, source_offset=0, source_hex=body.hex(),
                  source_body_sha256=sha(body),target_hex=target.hex(),target_body_sha256=sha(target),
                  relocations=rels)
    if run=='original':
        check(len(body)==421 and any('5probe4mark' in r['symbol'] for r in rels),'original')
        return result
    check(len(body)==len(target)==END-START,'extent')
    result.update(compare(body,target,rels))
    check(result['relocation_qualified'],'code')
    result['unwind'] = cfi(obj,sym,im,fdes[START])
    bound = []
    for r,(_,s),(label,k,v) in zip(rels,refs(obj,section(obj,sym)),BINDINGS,strict=True):
        i = r['offset']
        add = 12 if v==0x6167e7 else -4
        check(r['type']==k and r['addend']==add and label in r['symbol'] and
              not u32(body,i) and dest(target,START,i)==v,r)
        item = dict(destination=hex(v),offset=i)
        if k==2:
            check(data(obj,s)==TEXT and im.data[im.offset(v):im.offset(v)+16]==TEXT[add+4:add+20],r)
            item['literal_offset'] = add+4
        else:
            check((k==9 and body[i-2:i]==b'\xff\x15') or (k==4 and body[i-1]==232),r)
            if label=='memcmp':
                elf = ELFFile(BytesIO(im.data))
                imp, = [x for x in elf.get_section_by_name('.rela.dyn').iter_relocations()
                        if x['r_offset']==v]
                check(imp['r_info_type']==6 and not imp['r_addend'] and
                      elf.get_section_by_name('.dynsym').get_symbol(imp['r_info_sym']).name==label,r)
                item['import'] = label
            else:
                if k==9:
                    v = im.relative[v]
                    check(v=={'_rjem_malloc':0x6355830,'handle_error':0x141e264}[label],r)
                item.update(callee=hex(v),end=hex(fdes[v]['end']))
        bound.append(item)
    check(TEXT[-8:] in body and im.data[im.offset(0x6167d7):im.offset(0x6167d7)+40]==TEXT,'literal')
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        ok = compare(body,bad,rels)['relocation_qualified']
        moved = any(dest(bad,START,b['offset'])!=int(b['destination'],16) for b in bound)
        check(ok==moved,('bit',i))
    for j in range(len(rels)):
        check(not compare(body,target,rels[:j]+rels[j+1:])['relocation_qualified'],j)
    result['bindings'] = bound
    return result


def save(name,raw):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(raw)
    check((HERE/name).read_bytes()==raw,name)
    print(name,sha(raw))


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'node')
    fdes = {r['start']:r for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    check(fdes[START]['end']==END and ROUTER<CALL<CALL+5<=fdes[ROUTER]['end'],'FDE')
    site = im.data[im.offset(CALL):im.offset(CALL)+5]
    check(site[0]==232 and dest(site,CALL,1)==START,'router')
    other_call = 0x2c14c8c
    wrapper = im.data[im.offset(other_call):im.offset(other_call)+5]
    check(0x2c149b0<other_call<other_call+5<=fdes[0x2c149b0]['end'] and wrapper[0]==232 and
          dest(wrapper,other_call,1)==START,'wrapper')
    target = im.data[im.offset(START):im.offset(START)+END-START]
    import csv
    parent = HERE.parent/'RE-001-node115-l1-envelope/members.tsv'
    with parent.open() as f:
        members = [r for r in csv.DictReader(f,delimiter='\t') if r['owner']=='action-dispatch']
    member, = [r for r in members if int(r['start'],16)==START]
    check(member['comparison']=='open' and int(member['end'],16)==END and
          len(members)==672 and sum(r['comparison']=='open' for r in members)==65,'parent')
    row = probe('first',im,fdes,target)
    check(row==probe('second',im,fdes,target),'repeat')
    other = probe('original',im,fdes,target)
    print(own.SHA,subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip())
    print(hex(CALL),site.hex(),hex(START),hex(END),row['bytes'],row['raw_equal_bytes'],
          row['non_relocation_bytes'],len(row['bindings']),'control',len(other['source_hex'])//2)
    doc = dict(sha256=own.SHA,router=hex(ROUTER),site=hex(CALL),call=site.hex(),
               parent_sha256=sha(parent.read_bytes()),wrapper_call=wrapper.hex(),wrapper_site=hex(other_call),records=[row],control=other)
    save('bodies.bin',bytes.fromhex(row['source_hex']))
    save('comparison.json',(json.dumps(doc,indent=2,sort_keys=True)+'\n').encode())
