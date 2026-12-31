"""ABCI scalar field code generation and native call sites, node 115."""
from pathlib import Path
import json
import struct
import sys
sys.path.insert(0,'research/work-items/RE-009-i3923-abci-priority-tracker-field')
from verify_pt import Target, SHA, functions, inspect, frame, sha, operands, require, compare, UNITS

HERE = Path(__file__).resolve().parent
CASES = [
    ('dynamic',0x3d32d20,90,[
        (0x3c13960,0x3c14d32,0x2700,'max_order_distance_from_anchor'),
        (0x3c13960,0x3c14f51,0x2718,'max_hlp_withdraw_fraction_per_day'),
        (0x3d36020,0x3d36433,0x70,'delay_scale')]),
    ('fixed',0x3d336f0,95,[
        (0x3d30d90,0x3d3131e,0x340,'gms'),
        (0x3d30d90,0x3d31342,0x348,'vms')]),
]


def candidate(root,variant):
    paths = sorted((root/variant).glob('app-*.rcgu.o'))
    (sym,code,refs), = [row for row in functions(paths,UNITS[0][2]) if 'rmp_serde' in row[0]]
    _,pair = inspect(paths,sym,set())
    require(len(refs)==3 and refs[0][1]==refs[2][1],'edges')
    for (r,name),role in zip(refs,('serialize_f64','write_str','serialize_f64')):
        require(role+'17h' in name and (r['width'],r['kind'],r['addend'])==(4,4,-4),'role')
    helpers = []
    for _,sym in refs[:2]:
        (_,b,f), = functions(paths,sym.split('.llvm.')[0])
        helpers.append((b,[r for r,_ in f]))
    return code,[r for r,_ in refs],pair,helpers,sha((root/variant/'main.rs').read_bytes())


def callers(t,va,sites):
    result = []
    for parent,site,off,key in sites:
        ins = t.disassemble(parent,t.body(parent))
        n, = [j for j,i in enumerate(ins) if i.address==site]
        require(ins[n].mnemonic=='call' and ins[n].operands[0].imm==va,'call')
        first = n-(5 if va==0x3d32d20 else 4)
        load,lea = ins[first:first+2]
        require(load.mnemonic in ('movq','movsd') and
                load.op_str==f'xmm0, qword ptr [r15 + {off:#x}]','load')
        ptr = lea.address+lea.size+lea.disp
        require(lea.mnemonic=='lea' and lea.op_str.startswith('rdx, [rip') and
                t.read(ptr,len(key))==key.encode(),'key')
        if va==0x3d32d20:
            require(ins[n-2].mnemonic=='mov' and ins[n-2].op_str.split(',')[0]=='ecx'
                    and ins[n-2].operands[1].imm==len(key),'dynamic length')
        else:
            require(len(key)==3 and t.read(va+17,5)==bytes.fromhex('ba03000000'),'fixed length')
        result.append(dict(parent=parent,call=site,field_offset=off,literal=ptr,key=key,
                           instructions=t.read(load.address,site+5-load.address).hex()))
        print(hex(parent),hex(site),hex(off),key,hex(ptr))
    return result


def unwind(t,va,pair):
    cie,raw = pair
    row = t.fdes[va]
    adjusted = bytearray(raw)
    struct.pack_into('<Ii',adjusted,4,row['fde']+4-row['cie'],va-row['fde']-8)
    require(raw[8:12]==bytes(4) and row['lsda'] is None and cie==frame(t.read,row['cie'])
            and adjusted==frame(t.read,row['fde']),'unwind')
    return dict(cie=cie.hex(),placed_fde=adjusted.hex(),frame=row)


def main(a,b):
    require(a.resolve()!=b.resolve(),'roots')
    t = Target()
    print('RE-009 #3923 node #115',SHA)
    parent = 0x3d34dd0
    optional = operands(t.disassemble(parent,t.body(parent)),parent,t.fdes[parent]['end'])
    string,scalar,_,_ = [addr for ins,addr in optional.values()]
    require((scalar,string)==(0x4199450,0x41c6110),'optional field witnesses')
    records = []
    blob = b''
    for variant,va,n,sites in CASES:
        source = candidate(a,variant)
        other = candidate(b,variant)
        code,slots,pair,helpers,main_sha = source
        require(source[:2]==other[:2] and source[3:]==other[3:] and len(code)==n,'build drift')
        placed = bytearray(code)
        for r,dest in zip(slots,(scalar,string,scalar)):
            o = r['offset']
            require(code[o:o+4]==bytes(4),'object displacement')
            struct.pack_into('<i',placed,o,dest-4-va-o)
        native = t.body(va)
        cmp = compare(code,native,slots)
        require(placed==native and cmp['relocation_qualified'],'native bytes')
        hits = [v for v,row in t.fdes.items() if row['end']-v==n and
                compare(code,t.body(v),slots)['relocation_qualified']]
        require(hits==[va],'FDE uniqueness')
        info = unwind(t,va,pair)
        require(info==unwind(t,va,other[2]),'unwind drift')
        print(variant,hex(va),n,'raw',cmp['raw_equal_bytes'],'fixed',cmp['equal_non_relocation_bytes'],
              'placed',sha(placed),'CIE/FDE',len(pair[0]),len(pair[1]))
        calls = callers(t,va,sites)
        support = []
        for (body,fields),addr in zip(helpers,(scalar,string)):
            target = t.body(addr)
            check = compare(body,target,fields) if len(body)==len(target) else None
            support.append(dict(target=addr,length=len(target),code=body.hex(),slots=fields,comparison=check))
            print('helper',hex(addr),len(body),len(target),check and check['relocation_qualified'])
        for j in range(n):
            bad = bytearray(placed)
            bad[j] ^= 1
            require(bad!=native and compare(code,bad,slots)['relocation_qualified']==any(
                    r['offset']<=j<r['offset']+4 for r in slots),'bit control')
        for bad in (native[:-1],native+bytes(1)):
            try:
                compare(code,bad,slots)
            except ValueError as e:
                require('extent' in str(e),'length control')
            else:
                raise ValueError('wrong length accepted')
        records.append(dict(start=va,end=va+n,source_offset=len(blob),source_body_sha256=sha(code),
                            main_sha256=main_sha,target_body_sha256=sha(native),target=native.hex(),
                            comparison=cmp,relocations=slots,destinations=[scalar,string,scalar],
                            helpers=support,unwind=info,callers=calls))
        blob += code
    four,rel,_,_,digest = candidate(a,'four')
    require(candidate(b,'four')[:2]==(four,rel),'four build')
    bad = compare(four,t.body(0x3d336f0),rel)
    require(bad['non_relocation_difference_offsets']==[18],'length immediate control')
    print('four-byte key fails at +18, 185 single bit and four extent controls')
    doc = dict(node115=SHA,records=records,four=dict(code=four.hex(),main_sha256=digest,slots=rel,comparison=bad))
    for name,raw in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',blob)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes()==raw,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
