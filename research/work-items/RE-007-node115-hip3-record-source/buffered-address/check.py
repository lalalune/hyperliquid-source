"""Check the buffered DEX address formatter and its two call sites."""
import hashlib, io, json, runpy, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

parent = Path(__file__).parents[1]
s = runpy.run_path(str(parent/'metadata-dispatch/check.py'))
image,ends = s['load']()
rela = image.relocs()
items = s['items']
fields = runpy.run_path(str(items/'RE-010-dex-hip3-visitor/census.py'))['fields']
sys.path.insert(0,str(items/'RE-010-dex-cap-tree'))
from tree import unwind, eh_frame_records
elf = ELFFile(io.BytesIO(image.data))
fmt,slot,seq = 0x2eabb50,0x64e4d08,0x2228ba0
frame, = (r for r in eh_frame_records(image.data)[1] if r['start']==fmt)
ins = {}
for a in (0x2299050,seq,fmt):
    ins.update(s['body'](image,ends,a,ends[a]))

def relative(d,target):
    kind,va,off = rela[d]
    assert (kind,va)==(8,target)
    print('relative',hex(d),hex(target),image.data[off:off+24].hex())

relative(slot,fmt)
for a,op in {
    0x2228bd5:'movabs rbp, 0x8000000000000000',
    0x2228ceb:'je 0x2228d90',0x2228cf6:'jne 0x2228d40',
    0x2228d1c:'mov rdx, rax',0x2228d5f:'mov rdx, rax',
    0x2228d33:'je 0x2228ce0',0x2228d76:'jne 0x2228dc2',
    0x2228d7c:'cmp eax, -1',0x2228d7f:'je 0x2228e1a',
    0x229912f:'jmp 0x2228ba0',0x2228ce3:'call 0x2387b20',
    0x2228d0f:'mov esi, 0x2a',0x2228d14:'mov ecx, 0x14',
    0x2228d1f:'xor r8d, r8d',0x2228d22:'call rbx',0x2228d2a:'call 0x25e8bf0',
    0x2228d52:'mov esi, 0x2a',0x2228d57:'mov ecx, 0x14',
    0x2228d62:'xor r8d, r8d',0x2228d65:'call rbx',0x2228d6d:'call 0x25e8bf0',
    0x2228dbb:'call 0x227e1b0',
}.items():
    assert ins[a].mnemonic+' '+ins[a].op_str==op,hex(a)

def place(a,src,links,targets):
    dst = image.get(a,ends[a]-a)
    assert len(src)==len(dst)
    print('object body sha256',hashlib.sha256(src).hexdigest())
    placed = bytearray(src)
    print('source',hex(a),src.hex())
    for r,d in zip(links,targets,strict=True):
        off = r['offset']
        end = a+off+4
        assert r['width']==4 and r['addend']==-4 and src[off:off+4]==bytes(4)
        i, = (ins[x] for x in range(end-8,end) if x in ins and x+ins[x].size==end)
        if r['kind']==4:
            assert i.mnemonic=='call' and i.imm_size==4 and i.operands[0].imm==d
        else:
            assert r['kind']==(2 if i.mnemonic=='lea' else 9)
            assert i.disp_size==4 and 'rip' in i.op_str and end+i.disp==d
        struct.pack_into('<i',placed,off,d-end)
        print('edge',hex(i.address),hex(d),r['symbol'].split('.llvm.')[0])
    assert placed==dst
    for off in [0]+[r['offset'] for r in links]:
        bad = placed.copy()
        bad[off] ^= 1
        assert bad!=dst
    print('raw',sum(x==y for x,y in zip(src,dst)),'placed',len(dst),'mutants',len(links)+1)

prior = items/'RE-001-i3925-vaults-btreeset-collect-seq'
doc = json.loads((prior/'records.json').read_bytes())
assert doc['target_sha256']==s['pin']
record, = (r for r in doc['records'] if r['start']==seq)
pos = record['source_offset']
body = (prior/'bodies.bin').read_bytes()[pos:pos+record['size']]
assert hashlib.sha256(body).hexdigest()==record['source_body_sha256']
place(seq,body,record['relocations'],[0x25e7c10,0x64df480,slot,0x2387b20,0x25e8bf0,
    0x25e8bf0,0x227e1b0,0x64df4a0,0x642c1e0,0x64df520,0x64df498,0x64df4a0,0x63f0a50])

panic = {0x64df570:('slice_index_fail',0x16817e0),0x64df730:('5panic',0x1680e60),
         0x64df620:('panic_bounds_check',0x1680cbf)}
targets = [0x455d40,0x455d40,0x6460b18,0x64df570,0x6408a6,0x6460ad0,0x64df730,
           0x6460b30,0x64df620,0x6460b48,0x64df620,0x6460ae8,0x64df620,0x6460b00,0x64df620]

def compare(folder, mapped=False):
    found = []
    extents = []
    lock = (folder/'harness/Cargo.lock').read_bytes()
    assert hashlib.sha256(lock).hexdigest()=='8a09761862b5b051b2231cff01c5e748a827b91167c8e5a7e2fdc244f1021141'
    for path in [folder/"locations.o"] if mapped else sorted((folder/'release/deps').glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not isinstance(sym['st_shndx'],int):
                continue
            n = sym.name
            if 'collect_seqR' in n and 'BTreeSet' in n and '4User' in n and '6encode' in n:
                extents.append(sym['st_size'])
                print('association extent',sym['st_size'],n)
            if n.endswith('10impl_serde9serialize10to_hex_raw'):
                found.append((obj,sym))
    if not mapped:
        assert extents == [1174]*5
    (obj,sym), = found
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value']==0 and sym['st_size']==sec.data_size
    links = list(fields(obj,sec))
    place(fmt,sec.data(),[r for r,t in links],targets)
    print('unwind',unwind(elf,frame,sym.name,obj,sec))
    for (r,t),d in zip(links,targets,strict=True):
        if d in panic:
            name,target = panic[d]
            assert r['symbol'].endswith(name) and target in ends
            relative(d,target)
            continue
        raw = t.data()[r['symbol_offset']:]
        if d in (0x455d40,0x6408a6):
            assert raw and image.get(d,len(raw))==raw
            print('literal',hex(d),raw.hex(),raw.decode())
            continue
        assert len(raw)==24 and raw[:8]==bytes(8) and raw[16:]==image.get(d+16,8)
        relative(d,0x43ec23)
        tab = obj.get_section_by_name('.rela'+t.name)
        ptr, = tab.iter_relocations()
        assert ptr['r_offset']==0 and ptr['r_info_type']==1
        ref = obj.get_section(tab['sh_link']).get_symbol(ptr['r_info_sym'])
        off = ref['st_value']+ptr['r_addend']
        size = int.from_bytes(raw[8:16],'little')
        path = obj.get_section(ref['st_shndx']).data()[off:off+size]
        target = image.get(0x43ec23,int.from_bytes(image.get(d+8,8),'little'))
        if mapped:
            assert raw==image.get(d,24) and path==target
            assert path != target[:-1] + bytes([target[-1]^1])
            print('exact location and path',hex(d),raw.hex(),target.decode())
            continue
        assert path.endswith(b'impl-serde-0.4.0/src/serialize.rs') and target.endswith(b'impl-serde/src/serialize.rs')
        print('location',hex(d),raw.hex(),image.get(d,24).hex(),target.decode(),struct.unpack('<II',raw[16:]))
    return sec.data()

assert len(sys.argv)==3
first,second = map(Path,sys.argv[1:])
assert compare(first)==compare(second)==compare(first,True)==compare(second,True)
print('formatter builds agree')
