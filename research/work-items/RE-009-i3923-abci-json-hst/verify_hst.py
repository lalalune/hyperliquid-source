"""Two complete JSON tracker specializations, static ELF comparison only."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-009-i3923-abci-json-restore'))
from verify_restore import (SHA, Target, compare, require, sha, functions, frames, inspect,
                            operands, imports, helper_checks, ROLES)

# Probe labels are layout hypotheses. The two hash wrappers have the same bytes.
READERS = {0x4000c30:'AbciDigest', 0x40fd150:'L1Hash'}
CALLERS = [(0x3efb050,0x3efe187,0x4000c30),(0x3eed460,0x3eed4aa,0x4000c30),
           (0x3efb050,0x3efcdee,0x40fd150),(0x3eedce0,0x3eedd2a,0x40fd150)]
ROLES = {**ROLES, 0x392ea10:'BTreeMap',0x41ff1e0:'__FieldVisitor',0x3ca5930:'HeightMap',
         0x3ef2dc0:'deserialize_number',0x4094cd0:'deserialize_struct',0x403f420:'deserialize_struct',
         0x3fccd20:'deserialize_seq',0x3fcf6c0:'deserialize_seq',0x3fbc520:'deserialize_f64',
         0x4016510:'deserialize_struct',0x4024250:'deserialize_struct',0x3d838a0:'HashHardQuorum',
         0x3f36340:'VoteTrackerInner',0x3f34f60:'VoteTrackerInner',0x3f22070:'HashSignatureTracker',
         0x3f1c340:'HashSignatureTracker',0x3da47a0:'vec..Vec',0x3f1ec10:'HeightMap',
         0x3f2abd0:'HashHardQuorum',0x3f264d0:'HashHardQuorum',0x46f3240:'6custom',
         0x46f3e00:'Duration',0x3f2eb70:'result..Result',0x3f2bd20:'result..Result'}


def jump_table(t,paths,sym,va,addr,count):
    name = '.rodata.'+sym
    path, = [p for p in paths if name.encode() in p.read_bytes()]
    starts = {i.address for i in t.disassemble(va,t.body(va))}
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        syms = elf.get_section_by_name('.symtab')
        require(elf.get_section_by_name(name).data()==bytes(4*count),'table entries')
        entries = list(elf.get_section_by_name('.rela'+name).iter_relocations())
        wanted = []
        for off,r in zip(range(0,4*count,4),entries,strict=True):
            section = syms.get_symbol(r['r_info_sym'])['st_shndx']
            require(elf.get_section(section).name=='.text.'+sym and
                    r['r_info_type']==2 and r['r_offset']==off,'jump relocation')
            wanted.append(va+r['r_addend']-off)
        raw = t.read(addr,4*count)
        actual = [addr+x for x in struct.unpack(f'<{count}i',raw)]
        require(actual==wanted and len(set(actual))==count and set(actual)<=starts,'jump targets')
        return dict(address=addr,raw=raw.hex(),targets=actual)


def constants(t,paths,need,visitor,title,fields):
    out = {}
    for p in paths:
        raw = p.read_bytes()
        if not any(k.encode() in raw for k in need):
            continue
        with p.open('rb') as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                i = sym['st_shndx']
                if not isinstance(i,int):
                    continue
                label = sym.name or elf.get_section(i).name
                if label not in need:
                    continue
                dest = need[label]
                sec = elf.get_section(i)
                pos = sym['st_value']
                size = sym['st_size'] or sec.data_size
                body = sec.data()[pos:pos+size]
                rel = elf.get_section_by_name('.rela'+sec.name)
                item = dict(address=dest)
                if rel is None:
                    require(body==t.read(dest,len(body)),'constant '+hex(dest))
                    item['literal'] = body.hex()
                else:
                    r, = list(rel.iter_relocations())
                    ref = syms.get_symbol(r['r_info_sym'])
                    key = r['r_offset']
                    require(pos==0 and r['r_info_type']==1,'absolute pointer')
                    ptr = t.relative[dest+key]
                    item['pointer'] = ptr
                    if key==24:
                        require(len(body)==32 and body==t.read(dest,32) and 'Expected' in ref.name
                                and ptr in [visitor,0x5c4f180] and ptr in t.fdes,'vtable')
                        item['vtable'] = body.hex()
                        if ptr==visitor:
                            method, = functions(paths,ref.name)
                            (slot,literal), = method[2]
                            require(compare(method[1],t.body(ptr),[slot])['relocation_qualified'],'visitor fmt')
                            # Resolve the method's single string operand in its own object.
                            values,_ = inspect(paths,ref.name,{literal})
                            at, = [dest for _,dest in operands(t.disassemble(ptr,t.body(ptr)),ptr,
                                                              ptr+len(method[1])).values()]
                            require(values[literal]==t.read(at,len(title))==title,'visitor text')
                            item.update(text=at,method=method[1].hex())
                    else:
                        require(key==0 and len(body) in [16,24],'string record')
                        at = ref['st_value']+r['r_addend']
                        text = elf.get_section(ref['st_shndx']).data()
                        length = int.from_bytes(body[8:16],'little')
                        source = text[at:at+length]
                        native = t.read(ptr,int.from_bytes(t.read(dest+8,8),'little'))
                        if len(body)==16:
                            require(native==source==title+f' with {fields} elements'.encode(),'expected type')
                            item['expected'] = source.decode()
                        else:
                            suffix = b'/src/'+native.split(b'/')[-1]
                            require(source.endswith(suffix) and suffix in [b'/src/read.rs',b'/src/de.rs'],'file')
                            item.update(file=suffix.decode(),source=struct.unpack('<II',body[16:]),
                                        native=struct.unpack('<II',t.read(dest+16,8)))
                require(out.setdefault(dest,item)==item,'ambiguous data')
    require(set(out)==set(need.values()),'missing data')
    return [out[x] for x in sorted(out)]


def bind(t,paths,va,name,c,refs,roles,count,visitor,title,fields):
    b = t.body(va)
    slots = [r for r,s in refs]
    ops = operands(t.disassemble(va,b),va,va+len(b))
    require(list(ops)==[r['offset'] for r in slots],'all operands')
    bindings = []
    data = {}
    helpers = {}
    table = None
    for row,s in refs:
        off = row['offset']
        ins,addr = ops[off]
        kind = row['kind']
        require(c[off:off+4]==bytes(4) and row['addend']==-4,'field')
        dest = t.relative.get(addr,addr) if kind==9 else addr
        if kind==2 and t.section(addr)['name']!='.text':
            require(ins.mnemonic=='lea','address')
            role = t.section(addr)['name']
            if s=='.rodata.'+name:
                table = jump_table(t,paths,name,va,addr,count)
            else:
                require(data.setdefault(s,addr)==addr,'data reference')
        else:
            role = roles[dest]
            require(role in s and (ins.mnemonic=='lea' if kind==2 else ins.mnemonic=='call'),'role '+s)
            if kind==9:
                require(t.section(addr)['name']=='.got','GOT')
            if dest not in (0x64df508,0x63f0a50):
                require(dest in t.fdes,'callee')
                sym = s.removeprefix('.text.')
                require(helpers.setdefault(sym,dest)==dest,'helper target')
        bindings.append(dict(offset=off,address=addr,target=dest,role=role,symbol=s))
    require(table is not None,'jump table')
    details = constants(t,paths,data,visitor,title,fields)
    checks = helper_checks(t,paths,helpers)
    measured = {row['va'] for row in checks}
    omitted = sorted(set(helpers.values())-measured)
    return ops,bindings,helpers,table,details,checks,omitted


def controls(t,va,c,b,slots,ops,bindings,positions):
    for pos in positions:
        wrong = bytearray(b)
        wrong[pos] ^= 1
        require(not compare(c,wrong,slots)['relocation_qualified'],'fixed byte')
    for wrong in [b[:-1],b+b'\0']:
        try:
            compare(c,wrong,slots)
        except ValueError as e:
            require('extent' in str(e),'extent error')
        else:
            raise ValueError('wrong extent accepted')
    for link in bindings:
        off = link['offset']
        ins = ops[off][0]
        wrong = bytearray(ins.bytes)
        wrong[off+va-ins.address] ^= 1
        altered = t.disassemble(ins.address,bytes(wrong))
        require(operands(altered,va,va+len(b))[off][1]!=link['address'],'operand mutation')


def select(paths):
    variants = {}
    for name,code,refs in functions(paths,'18deserialize_struct'):
        for va,ty in READERS.items():
            if any('drop_in_place' in s and 'HashSignatureTracker$LT$p05_json..'+ty in s
                   and 'result..Result' not in s for _,s in refs):
                require(va not in variants,'ambiguous specialization')
                variants[va] = name,code,refs
    require(set(variants)==set(READERS),'both monomorphizations')
    return variants


def build(t,folder):
    paths = sorted((folder/'base').glob('*.rcgu.o'))
    forced = sorted((folder/'forced').glob('*.rcgu.o'))
    variants = select(paths)
    negative = select(forced)
    output = b''
    records = []
    for va,ty in READERS.items():
        name,c,refs = variants[va]
        b = t.body(va)
        slots = [r for r,s in refs]
        cmp = compare(c,b,slots)
        require(cmp['relocation_qualified'] and len(c)==9410,'reader')
        require(Counter(r['kind'] for r in slots)=={2:47,4:84,9:27},'RELA kinds')
        result = bind(t,paths,va,name,c,refs,ROLES,7,0x4228f10,b'struct HashSignatureTracker',6)
        ops,bindings,helpers,table,details,checks,omitted = result
        drop, = [h for h in checks if h['va']==0x392ea10]
        key, = [s for s,x in helpers.items() if x==drop['va']]
        (_,tree,_), = functions(paths,key)
        require(drop['comparison']['equal_non_relocation_bytes']==807,'tree mismatch')
        swaps = []
        for pos in [0x43,0x1f4]:
            part = tree[pos:pos+8]
            native = t.body(0x392ea10)[pos:pos+8]
            require(part==bytes.fromhex('b8000000004889df') and native==part[5:]+part[:5],
                    'independent moves')
            swaps.append(dict(offset=pos,compiled=part.hex(),target=native.hex()))
        drop['swaps'] = swaps
        _,bad,alt = negative[va]
        control = compare(bad,b,[r for r,s in alt])
        require(not control['relocation_qualified'] and
                [r['offset'] for r,s in alt if 'Tree$LT' in s and r['kind']==9]==[0x15e,0xd08,0x1cd7],
                'forced outline')
        require([link['offset'] for link in bindings if link['target']==0x392ea10]==[0x15d,0xd07,0x1cd6],
                'three direct calls')
        same = [x for x,r in t.fdes.items() if r['end']-x==len(c)]
        hits = sorted(x for x in same if compare(c,t.body(x),slots)['relocation_qualified'])
        require(hits==list(READERS),'twins only')
        controls(t,va,c,b,slots,ops,bindings,[0,0x15c,0xd06,0x1cd5,len(b)-5])
        records.append(dict(start=va,end=va+len(b),target=b.hex(),source_offset=len(output),
                            target_body_sha256=sha(b),source_body_sha256=sha(c),symbol=name,
                            probe_type=ty,comparison=cmp,relocations=slots,bindings=bindings,
                            constants=details,jump_table=table,helpers=checks,unmeasured=omitted,
                            same_extent=len(same),hits=hits,frame=t.fdes[va],unwind=frames(t,paths,name,va),
                            forced=dict(sha256=sha(bad),raw=control['raw_equal_bytes'],
                                        fixed=control['equal_non_relocation_bytes'])))
        output += c
    return records,output


def main(a,b):
    require(a.resolve()!=b.resolve(),'two builds')
    t = Target()
    imports(t)
    calls = []
    for parent,site,va in CALLERS:
        decoded = t.disassemble(parent,t.body(parent))
        ins,dest = operands(decoded,parent,t.fdes[parent]['end'])[site+1-parent]
        require(ins.address==site and ins.mnemonic=='call' and dest==va,'caller')
        calls.append(dict(parent=parent,site=site,target=dest,code=ins.bytes.hex()))
    first = build(t,a)
    require(first==build(t,b),'build drift')
    records,output = first
    inputs = {}
    for path in ['probe/Cargo.lock','base/lib.rs','forced/lib.rs']:
        raw = (a/path).read_bytes()
        require(raw==(b/path).read_bytes(),'different input')
        inputs[path] = sha(raw)
    print('RE-009 #3923 node #115',SHA,'two builds')
    for row in records:
        cmp = row['comparison']
        print(hex(row['start']),hex(row['end']),row['probe_type'],'raw',cmp['raw_equal_bytes'],
              'fixed',cmp['equal_non_relocation_bytes'],'slots',len(row['relocations']),
              'hits',list(map(hex,row['hits'])),'of',row['same_extent'])
        print('source',row['source_body_sha256'],'native',row['target_body_sha256'])
        print('forced',row['forced'])
        print('CIE FDE LSDA',*(len(v)//2 for v in row['unwind'].values()))
        print('dispatch',list(map(hex,row['jump_table']['targets'])))
        for item in row['constants']:
            print(hex(item['address']),{k:v for k,v in item.items() if k!='address'})
        for h in row['helpers']:
            print('helper',hex(h['va']),h['size'],h['native'],h['comparison'] and h['comparison']['relocation_qualified'])
        print('height tree',row['helpers'][0]['swaps'])
        print('unmeasured',list(map(hex,row['unmeasured'])))
    print('caller, short/long extent, fixed byte and operand controls passed')
    doc = dict(node115=SHA,inputs=inputs,callers=calls,records=records)
    for name,blob in [('census.json',(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode()),
                      ('bodies.bin',output)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
