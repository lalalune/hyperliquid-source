"""Static comparison of #115's pt field. All addresses are ELF VAs."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items').resolve()
sys.path.insert(0, str(PACKETS/'RE-009-node115-abci-checkpoint-execution'))
from verify import SHA, Target, compare, operands, require, sha
sys.path.insert(0, str(PACKETS/'RE-009-node115-abci-rmp-f64-serialize-field'))
from record import functions, UNITS

VA = 0x3d35550
SIZE = 1437
ROLES = {
    'write_str':0x41c6110, 'write_map_len':0x3d4f6d0, 'write_array_len':0x3d50270,
    'write_uint':0x3d517e0, 'serialize_newtype_struct':0x41a2600, 'collect_seq':0x4171970,
    'serialize_struct':0x419a000, 'serialize_f64':0x4199450, 'serialize_field':0x3d34dd0,
    'finish_grow':0x43bd550, 'do_reserve_and_handle':0x43bd910,
    'serialize_none':0x4199820, 'serialize_bool':0x4199640,
}


def role(name):
    key, = [k for k in ROLES if k+'17h' in name]
    return key


def frame(read, addr):
    return read(addr,4+int.from_bytes(read(addr,4),'little'))


def inspect(paths, name, literals):
    values = {}
    frames = []
    for path in paths:
        raw = path.read_bytes()
        if name.encode() not in raw and not any(s.encode() in raw for s in literals):
            continue
        with path.open('rb') as f:
            e = ELFFile(f)
            syms = e.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                idx = sym['st_shndx']
                if not isinstance(idx,int):
                    continue
                label = sym.name
                if not label and sym['st_info']['type']=='STT_SECTION':
                    label = e.get_section(idx).name
                if label in literals:
                    data = e.get_section(idx).data()
                    require(sym['st_value']==0 and values.setdefault(label,data)==data,'data definition')
                if label != name:
                    continue
                require(e['e_type']=='ET_REL' and sym['st_info']['type']=='STT_FUNC','object symbol')
                rel, = [x for x in e.get_section_by_name('.rela.eh_frame').iter_relocations()
                        if syms.get_symbol(x['r_info_sym'])['st_shndx']==idx]
                require(rel['r_info_type']==2 and rel['r_addend']==0,'frame PC32')
                data = e.get_section_by_name('.eh_frame').data()
                off = rel['r_offset']-8
                origin = off+4-struct.unpack_from('<I',data,off+4)[0]
                frames.append(tuple(frame(lambda p,n:data[p:p+n],i) for i in (origin,off)))
    require(set(values)==literals, 'literal coverage')
    pair, = frames
    return values, pair


def field(folder):
    paths = sorted(folder.glob('app-*.rcgu.o'))
    (sym,b,refs), = [x for x in functions(paths,UNITS[0][2]) if 'rmp_serde' in x[0] and len(x[1])>500]
    data, pair = inspect(paths,sym,{name for r,name in refs if r['kind']==2})
    roles = [data[name].decode() if r['kind']==2 else role(name) for r,name in refs]
    return paths,b,[r for r,_ in refs],roles,pair,refs


def build(out):
    paths,b,slots,roles,pair,refs = field(out/'target/release/deps')
    helpers = {}
    for (r,name),key in zip(refs,roles):
        if r['kind']==2 or key in helpers:
            continue
        token = name.removeprefix('.text.').split('.llvm.')[0]
        matches = functions(paths,token)
        (_,code,fields), = matches
        helpers[key] = code,[r for r,_ in fields]
    require(set(helpers)==set(ROLES),'helpers')
    inputs = {f:sha((out/f).read_bytes()) for f in ['probe/app/src/main.rs','probe/fu/src/lib.rs',
              'probe/Cargo.lock','probe/Cargo.toml','rmps/src/encode.rs','rmp/src/encode/dec.rs']}
    return b,slots,roles,pair,helpers,inputs


def main(out):
    t = Target()
    print('RE-009 #3923 node #115', SHA)
    require((out/'a').resolve() != (out/'b').resolve(), 'build roots')
    result = build(out/'a')
    other = build(out/'b')
    require(result[:3]==other[:3] and result[4:]==other[4:],'build drift')
    code,slots,roles,(cie,fde),helpers,inputs = result
    b = t.body(VA)
    comparison = compare(code,b,slots)
    require(len(b)==SIZE and comparison['relocation_qualified'],'field bytes')
    print('two builds',sha(code),'native',sha(b))
    print('raw', comparison['raw_equal_bytes'], 'fixed',comparison['equal_non_relocation_bytes'])
    hits = [addr for addr,row in t.fdes.items() if row['end']-addr==SIZE and
            compare(code,t.body(addr),slots)['relocation_qualified']]
    require(hits==[VA], 'nonunique')
    row = t.fdes[VA]
    actual = frame(t.read,row['fde'])
    def check_frame(common, raw):
        adjusted = bytearray(raw)
        struct.pack_into('<Ii',adjusted,4,row['fde']+4-row['cie'],VA-row['fde']-8)
        require(raw[8:12]==bytes(4) and adjusted==actual and common==frame(t.read,row['cie'])
                and row['lsda'] is None,'frame')

    check_frame(cie,fde)
    check_frame(*other[3])
    print('one FDE hit',hex(VA),hex(row['end']),'CIE/FDE',len(cie),len(fde))
    for start,site,dest in [(0x422ed40,0x422ee82,0x3c13960),(0x3c13960,0x3c153ac,VA)]:
        edges = operands(t.disassemble(start,t.body(start)),start,t.fdes[start]['end'])
        require(any(i.address==site and i.mnemonic=='call' and dst==dest for i,dst in edges.values()), 'caller')
    require(t.read(0x3c1539d,7)==bytes.fromhex('498d97381d0000'),'parent argument')
    external = operands(t.disassemble(VA,b),VA,VA+SIZE)
    require(list(external)==[r['offset'] for r in slots] and len(slots)==45,'slot positions')
    bindings = []
    for r,key in zip(slots,roles):
        off = r['offset']
        ins,dest = external[off]
        require(r['addend']==-4 and r['width']==4 and code[off:off+4]==bytes(4),'RELA')
        if r['kind']==2:
            require(ins.mnemonic=='lea' and t.read(dest,len(key))==key.encode(),key)
        else:
            require(r['kind']==4 and ins.mnemonic=='call' and ROLES[key]==dest,key)
        bindings.append(dict(offset=off,site=ins.address,role=key,destination=dest))
        bad = bytearray(b)
        bad[off]^=1
        require(compare(code,bad,slots)['relocation_qualified'] and
                operands(t.disassemble(VA,bytes(bad)),VA,VA+SIZE)[off][1]!=dest,'operand control')
    print('PC32 literals', [k for k,r in zip(roles,slots) if r['kind']==2])
    details = []
    for key,(source,rel) in helpers.items():
        native = t.body(ROLES[key])
        cmp = compare(source,native,rel) if len(source)==len(native) else None
        print(key,hex(ROLES[key]),len(source),len(native),cmp and cmp['relocation_qualified'])
        details.append(dict(role=key,code=source.hex(),slots=rel,native_length=len(native),
                            native_sha256=sha(native),comparison=cmp))
    controls = []
    for variant in ('name','required'):
        _,new,rs,labels,_,_ = field(out/variant)
        qualified = len(new)==SIZE and compare(new,b,rs)['relocation_qualified']
        print(variant,len(new),qualified,labels[-4:])
        if variant=='name':
            require(qualified and rs==slots and labels==['bad' if k=='mdb' else k for k in roles],
                    'literal control')
            bad_off = slots[roles.index('mdb')]['offset']
            require(t.read(external[bad_off][1],3)!=b'bad','changed key passed')
        else:
            require(not qualified,'required control')
        controls.append(dict(variant=variant,code=new.hex(),roles=labels,qualified=qualified))
    masked = {r['offset']+n for r in slots for n in range(4)}
    for n in range(SIZE):
        bad = bytearray(b)
        bad[n] ^= 1
        require(compare(code,bad,slots)['relocation_qualified']==(n in masked),'bit control')
    for bad in (b[:-1],b+b'\0'):
        try:
            compare(code,bad,slots)
        except ValueError as e:
            require('extent' in str(e),'extent error')
        else:
            raise ValueError('extent control')
    print('rejected',SIZE-len(masked),'fixed flips, 45 destination flips and two length changes')
    rec = dict(start=VA,end=VA+SIZE,source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(b),
               target=b.hex(),comparison=comparison,relocations=slots,bindings=bindings,
               frame=row,cie=cie.hex(),object_fde=fde.hex(),target_fde=actual.hex())
    doc = dict(node115=SHA,inputs=inputs,records=[rec],helpers=details,controls=controls)
    for name,data in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',code)]:
        path = HERE/name
        if sys.argv[2:]==['--save']:
            path.write_bytes(data)
        if name=='census.json':
            # The original object's CIE may have occupied another section offset.
            captured = json.loads(path.read_bytes())
            stored = captured['records'][0]
            check_frame(bytes.fromhex(stored['cie']),bytes.fromhex(stored['object_fde']))
            stored['object_fde'] = fde.hex()
            require(captured==doc,name)
        else:
            require(path.read_bytes()==data,name)


if __name__=='__main__':
    main(Path(sys.argv[1]))
