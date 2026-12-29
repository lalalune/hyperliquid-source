# SPDX-License-Identifier: MIT
import json, struct, re, hashlib, subprocess, tempfile, sys
from pathlib import Path
from io import BytesIO
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
if not __debug__:
    raise RuntimeError('Assertions required')
sha = lambda b: hashlib.sha256(b).hexdigest()
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
dr = '.data.rel.ro'

class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.sections = {s.name:s for s in ELFFile(BytesIO(self.data)).iter_sections()}
        self.rel = {}
        for a,k,v in struct.iter_unpack('<QQq', self.sections['.rela.dyn'].data()):
            assert a not in self.rel
            self.rel[a] = k,v

    def get(self, name, va, size):
        s = self.sections[name]
        i = va - s['sh_addr']
        assert 0 <= i <= s['sh_size'] - size
        p = s['sh_offset'] + i
        return self.data[p:p+size]

    def ptr(self, a, n, off):
        fields = [(i,self.rel[a+i]) for i in range(n) if a+i in self.rel]
        assert len(fields)==1 and fields[0][0]==off and fields[0][1][0]==8
        return fields[0][1][1]

    def method(self, v):
        code = self.get('.text',v,25)
        ins = list(md.disasm(code,v))
        assert [i.mnemonic for i in ins]==['mov','mov','mov','lea','mov','jmp']
        lea = ins[3]
        assert lea.operands[1].mem.base==X86_REG_RIP and lea.disp_size==4
        assert lea.address+lea.disp_offset==v+14
        addr = lea.address+lea.size+lea.disp
        return code,addr,self.get('.rodata',addr,ins[4].operands[1].imm)

def edge(name,offset,kind,addend):
    section = obj.get_section_by_name('.rela'+name)
    [r] = section.iter_relocations()
    assert (r['r_offset'],r['r_info_type'],r['r_addend'])==(offset,kind,addend)
    sym = obj.get_section(section['sh_link']).get_symbol(r['r_info_sym'])
    assert sym['st_value']==0
    return obj.get_section(sym['st_shndx'])

def place(code,v,addr):
    return code[:14]+struct.pack('<i',addr-v-18)+code[18:]

node = Image('artifacts/node/115/hl-node')
digest = sha(node.data)
assert digest=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
with tempfile.TemporaryDirectory(dir='work') as temp:
    subprocess.run(['rustc','+1.95.0','-O','-C','lto=fat','-C','panic=abort',
                    '--crate-type','cdylib','--emit=obj,link','--out-dir',temp,P/'visitors.rs'],check=True)
    obj = ELFFile(BytesIO((Path(temp)/'visitors.o').read_bytes()))
    lib = Image(Path(temp)/'libvisitors.so')

windows = json.loads(Path('research/byte-windows/fp-dex-registry.json').read_text(encoding="utf-8"))['windows']
seeds = {}
for w in windows:
    m = re.fullmatch(r'dex-registry Visitor::expecting\((.+)\) \(0x[0-9a-f]+\)', w['label'])
    if m:
        assert w['end']==w['start']+25
        seeds[w['start']] = m[1]
assert len(seeds)==33
tables = {a-24:v for a,(k,v) in node.rel.items() if k==8 and v in seeds}
assert len(tables)==49 and set(tables.values())==seeds.keys()
sources = {}
raw = bytearray()
for label in sorted(set(seeds.values())):
    name = label.split()[-1]
    [sym] = lib.sections['.dynsym'].get_symbol_by_name(name)
    root = sym['st_value']
    assert sym['st_size']==16
    table = edge(dr+'.'+name,8,1,0)
    assert table['sh_size']==32 and table['sh_addralign']==8
    method = edge(table.name,24,1,0)
    literal = edge(method.name,14,2,-4)
    t = lib.ptr(root,16,8)
    v = lib.ptr(t,32,24)
    code,addr,data = lib.method(v)
    assert lib.get(dr,t,32)==table.data()==struct.pack('<4Q',0,0,1,0)
    assert place(method.data(),v,addr)==code
    assert data==literal.data()==label.encode()
    sources[label] = dict(root=root,table=t,method=v,literal=addr,code=code.hex(),
                          string=data.hex(),offset=len(raw),section=table.name)
    raw.extend(table.data())
print(len(sources),len(tables))


# Freeze the index rows needed for replay, then verify PC-relative FDEs directly.
record = sys.argv[1:]==['--record']
def output(name,b):
    if record:
        (P/name).write_bytes(b)
    assert (P/name).read_bytes()==b, name

def save(name,x):
    output(name,(json.dumps(x,sort_keys=True,indent=1)+'\n').encode())

if record:
    import bisect, csv
    with open('work/index/node-115-fde.tsv') as f:
        index = {int(r['start_va'],16):int(r['fde_va'],16) for r in csv.DictReader(f,delimiter='\t')}
    starts = sorted(index)
    refs = {}
    text = node.sections['.text']
    b = text.data()
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',b):
        pc = text['sh_addr']+m.start()
        dest = pc+7+struct.unpack_from('<i',b,m.end())[0]
        if dest in tables and dest not in refs:
            start = starts[bisect.bisect_right(starts,pc)-1]
            refs[dest] = [index[start],pc]
    save('anchors.json',dict(methods={hex(v):index[v] for v in seeds},
                             refs={hex(t):r for t,r in refs.items()}))
anchors = json.loads((P/'anchors.json').read_text(encoding="utf-8"))

def bounds(fde):
    length,cie,delta,size = struct.unpack('<IIiI',node.get('.eh_frame',fde,16))
    assert length>=12 and cie and size>0
    return fde+8+delta,size

def check(t,label):
    s = sources[label]
    off = s['offset']
    assert t%8==0 and node.get(dr,t,32)==raw[off:off+32], 'table'
    v = node.ptr(t,32,24)
    assert v in seeds, 'pointer'
    assert bounds(anchors['methods'][hex(v)])==(v,25)
    code,addr,data = node.method(v)
    assert data.hex()==s['string'], 'literal'
    assert code==place(bytes.fromhex(s['code']),v,addr), 'method'
    return v,addr,code

rows,logs,controls = [],{},{}
registry = json.loads(Path('research/data-windows.json').read_text(encoding="utf-8"))
registered = registry['data_windows'][:]
for path in registry['shards']:
    registered.extend(json.loads(Path(path).read_text(encoding="utf-8"))['data_windows'])
for t,v in sorted(tables.items()):
    label = seeds[v]
    assert not any(w['id']!=f'node115-dex-visitor-table-{t:x}' and w['address']<t+32 and t<w['address']+w['size'] for w in registered)
    method,addr,code = check(t,label)
    assert method==v
    fde,pc = anchors['refs'][hex(t)]
    start,size = bounds(fde)
    assert start<=pc<=start+size-7
    ins = {i.address:i for i in md.disasm(node.get('.text',start,pc+7-start),start)}
    i = ins[pc]
    assert i.mnemonic=='lea' and i.operands[1].mem.base==X86_REG_RIP and pc+i.size+i.disp==t
    actual = node.get(dr,t,32)
    reloc = [dict(offset=24,width=8,kind=8,addend=v)]
    logs[hex(t)] = dict(label=label,raw=actual.hex(),relocations=reloc,method=code.hex(),
                        literal=addr,string=node.get('.rodata',addr,len(label)).hex(),
                        lea=i.bytes.hex(),caller=start,pc=pc)
    off = sources[label]['offset']
    rows.append(dict(id=f'node115-dex-visitor-table-{t:x}',target='node115',component='dex-registry',
        label=f'{label} visitor vtable ({t:#x})',section=dr,address=t,size=32,
        target_body_sha256=sha(actual),source_kind='Rust 1.95.0 cdylib, fat LTO',
        source=dict(path=str(P/'tables.bin'),encoding='binary',offset=off,length=32,
                    body_sha256=sha(raw[off:off+32])),
        boundary_basis='Whole 32-byte Rust input section, one method relocation and direct LEA',
        evidence=str(P/'comparison.json'),
        relocations=dict(path=str(P/'comparison.json'),pointer=['tables',hex(t),'relocations'])))
    neighbor = min((a for a in tables if seeds[tables[a]]!=label),key=lambda a:abs(a-t))
    wrong = tables[neighbor]
    try:
        check(neighbor,label)
    except AssertionError as error:
        assert str(error)=='literal'
        controls.setdefault('nearest_other_table',[]).append([hex(t),hex(neighbor),str(error)])
    else:
        raise RuntimeError((t,neighbor))
    for test,a,pointer in [('adjacent',t+8,v),('interior',t,v+1),('other',t,wrong)]:
        old = node.rel[t+24]
        node.rel[t+24] = 8,pointer
        try:
            check(a,label)
        except AssertionError as error:
            assert str(error)==dict(adjacent='table',interior='pointer',other='literal')[test]
            controls.setdefault(test,[]).append([hex(a),hex(pointer),str(error)])
        else:
            raise RuntimeError((t,test))
        finally:
            node.rel[t+24] = old
output('tables.bin',bytes(raw))
save('comparison.json',dict(target=digest,sources=sources,tables=logs,controls=controls))
save('candidates.json',dict(schema_version=1,windows=[],data_windows=rows))
print(digest, 'tables',len(rows),'raw bytes',32*len(rows),'controls',sum(map(len,controls.values())))
