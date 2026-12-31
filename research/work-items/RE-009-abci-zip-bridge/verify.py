"""RE-009 #3923. Static check of the #115 59-slot Rayon bridge and both panic locations."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
PREVIOUS = Path('research/work-items/RE-009-i3910-b-root-dispatch')
spec = importlib.util.spec_from_file_location('dispatch115', PREVIOUS/'verify.py')
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
import unwind_compare_115 as unwind

elf, require = old.elf, old.require
A, ZIP = old.BRIDGE, old.ZIP
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check_path(src, op, node, addr):
    left, right = old.location(src, op), old.location(node, addr)
    suffix, line, column = old.LOCATIONS[addr]
    require(bool(left == right and left['file'].endswith(suffix) and
            (left['line'], left['column']) == (line, column)), 'location')
    path = src.read(src.got[op],left['length'])
    require(path == node.read(node.got[addr],right['length']), 'full file bytes')
    return left


def verify(path):
    node = elf.target()
    require(elf.sha(node.data)==SHA,'node')
    src = elf.Image(path.read_bytes())
    left, right = unwind.Image(src.data),unwind.Image(node.data)
    symbols = src.elf.get_section_by_name('.symtab')
    rels = list(src.elf.get_section_by_name('.rela.text').iter_relocations())
    funcs = [s for s in symbols.iter_symbols() if s['st_info']['type']=='STT_FUNC']
    callback, = [s for s in funcs if 'with_producer' in s.name and 'CallbackB' in s.name and 'zip' in s.name]
    addresses = {ZIP:callback['st_value']}
    records = []
    old_report = json.loads((PREVIOUS/'records.json').read_text())
    require(old_report['target_sha256']==SHA and old.descriptors(node)==old_report['target_descriptors'],
            '59 descriptor inputs')
    require(node.read(0x54435b2,6).hex()=='ba3b000000e8' and
            elf.dest(node.read(0x54435b2,10),0x54435b2,6)==ZIP,'caller')

    def operands(start,size):
        return [(r['r_offset']-start,r,symbols.get_symbol(r['r_info_sym']))
                for r in rels if start<=r['r_offset']<start+size]

    for a,n in [(ZIP,137),(A,715)]:
        s = addresses[a]
        func, = [f for f in funcs if f['st_value']==s and f['st_size']==n]
        require(node.ends[a]==a+n and left.fdes[s]['end']==s+n,'extent')
        body, native = src.read(s,n),node.read(a,n)
        refs,placed = [],bytearray(body)
        for (p,r,sym),(expect,(kind,token,op,addr)) in zip(
                operands(s,n),old.FIELDS[a].items(),strict=True):
            require((p,r['r_info_type'],r['r_addend'])==(expect,kind,-4) and token in sym.name,'field')
            src_op = elf.dest(body,s,p)
            require(elf.dest(native,a,p)==op,'target operand')
            bound = src.got[src_op] if kind==9 else src_op
            require((node.got[op] if kind==9 else op)==addr and bound==sym['st_value'],'binding')
            field = dict(offset=p,type=kind,addend=-4,symbol=sym.name,source_operand=src_op,
                         source_destination=bound,target_operand=op,target_destination=addr)
            if addr in old.LOCATIONS:
                loc = check_path(src,src_op,node,addr)
                before, = [x for x in old_report['records'][1]['relocations'] if x['offset']==p]
                require(before['target_location']==loc and before['source_location']!=loc,'prior negative')
                field.update(location=loc,previous=before['source_location'])
                print('path',hex(op),loc)
            elif addr==old.MESSAGE[2]:
                require(src.read(src_op,9)==node.read(op,9)==b'mid > len','literal')
                field['literal']='mid > len'
            else:
                require(addresses.setdefault(addr,bound)==bound and sym['st_size']==node.ends[addr]-addr,
                        'callee')
            struct.pack_into('<i',placed,p,op-a-p-4)
            refs.append(field)
        diff = elf.differences(body,native,old.FIELDS[a])
        require(placed==native,'placement')
        sf,tf = left.frame(s),right.frame(a)
        status = unwind.cause(sf,tf)
        require(status=='equal' and sf['lsda'] is None and tf['lsda'] is None,'frame')
        print(hex(a),len(body),'raw',n-len(diff),'outside',n-len(refs)*4,'frame',status)
        records.append(dict(start=a,end=a+n,symbol=func.name,source_va=s,source_offset=0,
                            source_body_sha256=elf.sha(body),target_body_sha256=elf.sha(native),
                            raw_equal_bytes=n-len(diff),raw_difference_offsets=diff,relocations=refs,
                            source_frame=sf,target_frame=tf,unwind=status))
    helpers = []
    for a in (old.TLS,old.WORKER,old.REGISTRY,old.PANIC[3]):
        s,n = addresses[a],node.ends[a]-a
        src_code,target = src.read(s,n),node.read(a,n)
        fields = operands(s,n)
        differences = elf.differences(src_code,target,[p for p,_,_ in fields])
        h = dict(start=a,length=n,source_sha256=elf.sha(src_code),target_sha256=elf.sha(target),
                 fields=[(p,r['r_info_type'],sym.name) for p,r,sym in fields],differences=differences)
        if a in (old.TLS,old.WORKER):
            p,r,sym = fields[0]
            require(r['r_info_type']==22 and 'WORKER_THREAD_STATE' in sym.name,'TLS symbol')
            h['tls']=[src_code[p:p+4].hex(),target[p:p+4].hex()]
        helpers.append(h)
    require(helpers[0]['tls']==helpers[1]['tls'] and helpers[0]['tls'][1]=='78fbffff','TLS')
    print('TLS source and target',helpers[0]['tls'])
    mask = {p+i for p in old.FIELDS[A] for i in range(4)}
    hits = [a for a,b in node.ends.items() if b-a==715 and
            all(i in mask or x==y for i,(x,y) in enumerate(zip(body,node.read(a,715),strict=True)))]
    require(A in hits,'FDE scan')
    print('FDE hits',list(map(hex,hits)))
    records[1]['hits'] = hits
    for j in range(len(native)):
        bad = bytearray(native)
        bad[j] ^= 1
        try:
            elf.differences(body,bad,old.FIELDS[A])
            accepted = True
        except ValueError:
            accepted = False
        require(accepted==(j in mask) and bad!=placed,'mutation')
    for p,addr in [(675,0x64bcbd8),(700,0x64bcc08)]:
        bad = bytearray(native)
        struct.pack_into('<i',bad,p,addr-A-p-4)
        elf.differences(body,bad,old.FIELDS[A])
        require(bad!=placed and old.location(node,addr)!=old.location(node,old.FIELDS[A][p][2]),'swapped location')
    print('715 single-byte mutations and both wrong panic locations rejected')
    return body,dict(target_sha256=SHA,records=[records[1]],callback=records[0],helpers=helpers,
                     sources={str(p):elf.sha(p.read_bytes()) for p in (PREVIOUS/'main.rs',
                     PREVIOUS/'Cargo.toml',PREVIOUS/'Cargo.lock',PREVIOUS/'verify.py',
                     Path('src/node115-db/checkpoint-hash/dispatch.rs'))})


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('image',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    print('RE-009 #3923',SHA)
    code,report = verify(args.image)
    for name,data in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,elf.sha(data))
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,str(name))
