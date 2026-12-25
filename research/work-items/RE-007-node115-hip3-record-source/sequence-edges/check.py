"""Trace the concrete association build through the pair and sequence edges."""
import io, json, re, runpy, struct, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

parent = Path(__file__).parents[1]
s = runpy.run_path(str(parent/'metadata-dispatch/check.py'))
loop = s['items']/'RE-010-dex-sub-deployer-loop'
build = runpy.run_path(str(loop/'census.py'))
fields = build['HIGH']['fields']
image, ends = s['load']()
doc = json.loads((loop/'census.json').read_bytes())
root, = doc['records']
assert doc['target_sha256']==s['pin']
objects = {}
global_defs = {}
def scan(folder):
    for path in sorted((folder/'release/deps').glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not isinstance(sym['st_shndx'],int):
                continue
            objects[obj,sym.name] = sym
            if sym['st_info']['bind']!='STB_LOCAL':
                global_defs[sym.name] = obj

def clean(n):
    return re.sub(r'\.llvm\.[0-9]+','.llvm.private',n)

def symbol(n):
    return n.removeprefix('.text.unlikely.').removeprefix('.text.')

def lookup(obj,n):
    return (obj if (obj,n) in objects else global_defs[n],n)

def function(obj,name):
    sym = objects[obj,name]
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value']==0 and sym['st_size']==sec.data_size
    return sec

# Expected ELF VA destinations in object relocation order.
reserve, grow, free, resume = 0x231e050, 0x231dc90, 0x64df4a0, 0x63f0a50
sites = {
    root['start']: [v for k,v in sorted(doc['sites'][str(root['start'])].items(),key=lambda x:int(x[0]))],
    0x227e2e0: [0x25e7940,free,0x64df508,free,grow,reserve,free,resume],
    0x22927f0: [0x25e7c10,0x2bc7610,0x2299050,0x22999e0,free,reserve,free,resume],
    0x2299050: [0x25e7c10,0x25e9f10,free,0x2228ba0],
    0x2bc7610: [0x60938c,0x453c30,0x60caac,0x60c9ff,0x2bc6150,
                0x60ca4e,0x60ca2a,0x60cabd,0x60ca3b,0x60ca8b]+[reserve]*33,
    0x2bc6150: [0x6092a4,0x458620,0x25e8bf0]+[reserve]*14,
    0x25e7940: [0x25eab50]+[grow]*3+[reserve]*3,
    0x25e7c10: [0x25eab50]+[reserve]*3,
    0x25eab50: [],
    0x25e8bf0: [0x64df508]+[reserve]*8,
    0x25e9f10: [reserve]*9,
    grow: [0x64df580,0x64df588,0x64df590,0x64df480],
    reserve: [0x64df498,grow,0x64df498],
}
slots = {0x64df580:('_rjem_rallocx',0x635a790),0x64df588:('_rjem_realloc',0x635a7a0),
         0x64df590:('_rjem_mallocx',0x63577f0),0x64df508:('memcpy',0)}
slots.update({int(k):(n,d) for k,(d,n) in doc['got'].items()})
rela = image.relocs()
elf = ELFFile(io.BytesIO(image.data))
sys.path.insert(0,str(s['items']/'RE-010-dex-cap-tree'))
from tree import unwind, eh_frame_records, literal
frames = {r['start']:r for r in eh_frame_records(image.data)[1]}
dyn = elf.get_section_by_name('.dynsym')
for va,(n,d) in sorted(slots.items()):
    info,addend,at = rela[va]
    assert addend==d
    if d:
        assert info==8
    else:
        assert info & 0xffffffff == 6 and dyn.get_symbol(info>>32).name==n
    print('slot',hex(va),n,hex(d),image.data[at:at+24].hex())
assert image.get(resume,2)==b'\xff\x25'
slot = resume+6+struct.unpack('<i',image.get(resume+2,4))[0]
entry, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset']==slot]
assert entry['r_info_type']==7 and dyn.get_symbol(entry['r_info_sym']).name=='_Unwind_Resume'
print('resume',hex(slot),image.get(resume,6).hex())
gaps = {0x22999e0:(346,324),0x2228ba0:(1184,701)}
ins = {}
for va in sorted(sites.keys()|gaps.keys()):
    ins.update(s['body'](image,ends,va,ends[va]))

def constant(obj,sec,t,a,d,offset):
    if d in (0x60938c,0x6092a4):
        assert offset==0 and t.data_size=={0x60938c:64,0x6092a4:32}[d]
        table = obj.get_section_by_name('.rela'+t.name)
        rows = list(table.iter_relocations())
        assert 4*len(rows)==t.data_size
        for j,r in enumerate(rows):
            sym = obj.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
            assert r['r_info_type']==2 and r['r_offset']==4*j
            assert obj.get_section(sym['st_shndx']).name==sec.name
            arm = a+sym['st_value']+r['r_addend']-4*j
            raw = image.get(d+4*j,4)
            assert a<=arm<ends[a] and arm in ins and struct.pack('<i',arm-d)==raw
            assert struct.pack('<i',(arm-d)^1)!=raw
            print('arm',hex(d),j,raw.hex(),hex(arm))
    elif d==0x642c1e0:
        assert offset==0 and rela[d][0]==8
        path,line,col,addr = literal(obj,t,elf,d,{d:rela[d][1]})
        assert (line,col)==(525,17) and path.endswith('/encode.rs')
        print('counter location',addr,line,col,image.get(d,24).hex())
    else:
        data = t.data()[offset:]
        assert data and image.get(d,len(data))==data
        print('literal',hex(d),offset,data.hex(),data.decode())

def compare(folder):
    objects.clear()
    global_defs.clear()
    scan(folder)
    node, = [(o,n) for o,n in objects if all(x in n for x in
             ('collect_seq','AssocIter','Hip3DeployAction','FallibleWriter','BTreeSet'))]
    bindings = {root['start']:node}
    result = {}
    count = raw = total = 0
    while pending := bindings.keys()-result.keys():
        a = min(pending)
        obj,name = bindings[a]
        sec = function(obj,name)
        data = result[a] = sec.data()
        dst = image.get(a,ends[a]-a)
        print('object',hex(a),clean(name),data.hex())
        if a in gaps:
            assert (len(data),len(dst))==gaps[a]
            print('extent failure',hex(a),len(data),len(dst))
            continue
        assert len(data)==len(dst)
        if a==root['start']:
            assert data==(loop/'bodies.bin').read_bytes()
        placed = bytearray(data)
        offsets = []
        for (r,t),d in zip(fields(obj,sec),sites[a],strict=True):
            off = r['offset']
            n = symbol(r['symbol'])
            end = a+off+4
            assert r['addend']==-4 and data[off:off+4]==bytes(4)
            i, = [ins[x] for x in range(end-15,end) if x in ins and x+ins[x].size==end]
            if r['kind']==4:
                assert i.mnemonic in ('call','jmp') and i.imm_size==4 and i.operands[0].imm==d
                if d==resume:
                    assert n=='_Unwind_Resume'
                elif d in sites or d in gaps:
                    child = lookup(obj,n)
                    assert bindings.setdefault(d,child)==child
            else:
                assert i.disp_size==4 and 'rip' in i.op_str and end+i.disp==d
                if r['kind']==9:
                    assert n.endswith(slots[d][0])
                else:
                    assert r['kind']==2 and t is not None
                    constant(obj,sec,t,a,d,r['symbol_offset'])
            struct.pack_into('<i',placed,off,d-end)
            offsets.append(off)
            print('edge',hex(i.address),off,r['kind'],hex(d),clean(n))
        assert placed==dst
        unwind(elf,frames[a],name,obj,sec)
        print('CFI and LSDA pass',hex(a))
        if a==0x22927f0:
            # Both serializer paths have array length and tuple calls.
            # Substituting the direct key writer must break placed equality.
            bad = placed.copy()
            struct.pack_into('<i',bad,199,0x2bc8a50-a-203)
            assert bad!=dst
            print('wrong direct key destination rejected')
        for off in [0]+offsets:
            bad = placed.copy()
            bad[off] ^= 1
            assert bad!=dst
        equal = sum(x==y for x,y in zip(data,dst))
        print('match',hex(a),equal,len(data),len(offsets))
        total += len(data)
        raw += equal
        count += len(offsets)
    assert result.keys()==sites.keys()|gaps.keys()
    print('matched',len(sites),'raw',raw,'placed',total,'fields',count,'extent failures',len(gaps))
    return result

if __name__=='__main__':
    def run():
        with tempfile.TemporaryDirectory(dir=Path('work').resolve()) as tmp:
            folder = Path(tmp)/'build'
            build['build'](folder)
            return compare(folder)
    if len(sys.argv)==3:
        first, second = (compare(Path(x)) for x in sys.argv[1:])
    else:
        assert len(sys.argv)==1
        first, second = run(),run()
    assert first==second
    print('two builds agree')
