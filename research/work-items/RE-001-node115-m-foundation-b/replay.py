from pathlib import Path
import hashlib, json, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(node.read_bytes()) == digest
print('node115', digest, flush=True)
base = 0x6482698
names = ['write_str','write_char','write_fmt']
starts = [0x14cd3b0,0x41c6bb0,0x41c6cf0]
core = 0x1680500
fde = {}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    a,b,n,section,*_ = line.split()
    if int(a,16) in starts+[core]:
        assert section == '.text' and int(b,16)-int(a,16)==int(n)
        fde[int(a,16)] = int(n)

def data(e,section,a,n):
    s = e.get_section_by_name(section)
    i = a-s['sh_addr']
    assert 0 <= i <= s['sh_size']-n
    e.stream.seek(s['sh_offset']+i)
    return e.stream.read(n)

def relative(e):
    r = e.get_section_by_name('.rela.dyn')
    return {x:(k,y) for x,k,y in struct.iter_unpack('<QQq',r.data())}

def refs(body,a):
    assert body[6:9]==bytes.fromhex('488d35') and body[13:15]==bytes.fromhex('ff25')
    return tuple(a+i+4+struct.unpack_from('<i',body,i)[0] for i in (9,15))

def slots(r,a):
    return {x-a:v for x,v in r.items() if a<=x<a+48}

def check(out):
    obj, = out.glob('probe.probe.*rcgu.o')
    o = ELFFile(obj.open('rb'))
    l = ELFFile((out/'probe').open('rb'))
    t = ELFFile(node.open('rb'))
    sym = list(l.get_section_by_name('.symtab').iter_symbols())
    methods = []
    for name in names:
        s, = [s for s in sym if 'LimitedWriter' in s.name and name in s.name]
        methods.append(s)
    writer, = [s for s in sym if s.name.endswith('_4core3fmt5write')]
    tables = []
    for r in o.iter_sections():
        if not r.name.startswith('.rela.data.rel.ro'): continue
        keys = []
        for item in r.iter_relocations():
            s = o.get_section(r['sh_link']).get_symbol(item['r_info_sym'])
            keys.append((item['r_offset'],item['r_info_type'],item['r_addend'],
                         o.get_section(s['st_shndx']).name if isinstance(s['st_shndx'],int) else s.name))
        if keys == [(24+i*8,1,0,'.text.'+s.name) for i,s in enumerate(methods)]:
            tables.append(o.get_section(r['sh_info']).data())
    raw, = tables
    assert len(raw)==48
    print('ET_REL',raw.hex(),'R_X86_64_64',names, flush=True)
    lr,tr = relative(l),relative(t)
    src = [s['st_value'] for s in methods]
    lb, = [x-24 for x,v in lr.items() if v==(8,src[0]) and
           slots(lr,x-24)=={24+8*i:(8,a) for i,a in enumerate(src)}]
    sec = '.data.rel.ro'
    assert data(l,sec,lb,48)==raw
    print('linked',hex(lb),[hex(a) for a in src], flush=True)
    for s,a in zip(methods+[writer],starts+[core]):
        u,n = s['st_value'],s['st_size']
        assert fde[a]==n
        b,c = data(l,'.text',u,n),data(t,'.text',a,n)
        print(hex(u),hex(a),n,sha(b),sha(c), flush=True)
        if a==starts[2]:
            assert n==19 and b[:9]+b[13:15]==c[:9]+c[13:15]
            for body,addr,table,rel,dest in [(b,u,lb,lr,writer['st_value']),(c,a,base,tr,core)]:
                tab,got = refs(body,addr)
                print('write_fmt',body.hex(),hex(tab),hex(got),hex(rel[got][1]), flush=True)
                assert tab==table and rel[got]==(8,dest)
        else:
            assert b==c
    expected = {24+i*8:(8,a) for i,a in enumerate(starts)}
    def match(body,ptr):
        return body==raw and ptr==expected
    actual = data(t,sec,base,48)
    ptr = slots(tr,base)
    print('target',actual.hex(),ptr, flush=True)
    assert match(actual,ptr)
    near = slots(tr,base-48)
    for label,body,r in [
        ('previous',data(t,sec,base-48,48),near),
        ('previous slots',actual,near),
        ('wrong char',actual,ptr|{32:near[32]}),
        ('swap',actual,ptr|{24:ptr[32],32:ptr[24]}),
        ('missing',actual,{k:v for k,v in ptr.items() if k!=40}),
        ('size bit',actual[:8]+bytes([actual[8]^1])+actual[9:],ptr)]:
        assert not match(body,r)
        print('reject',label,body[:24].hex(),r, flush=True)
    path = packet.as_posix()
    info = dict(target_sha256=digest,relocations=[
        dict(offset=k,width=8,kind=v[0],addend=v[1]) for k,v in sorted(ptr.items())])
    row = dict(id='node115-foundation-limited-writer-vtable-6482698',target='node115',
        component='foundation',label='LimitedWriter fmt::Write vtable (0x6482698)',
        section=sec,address=base,size=len(raw),target_body_sha256=sha(actual),
        source=dict(path=path+'/table.bin',encoding='binary',offset=0,length=len(raw),body_sha256=sha(raw)),
        source_kind='rustc 1.95.0 project limited_display.rs ET_REL input section',
        boundary_basis='Complete 48-byte input section, three absolute method relocations, linked self-reference and #115 RELATIVE slots',
        evidence=path+'/records.json',relocations=dict(path=path+'/records.json',pointer=['relocations']))
    for name,content in [('table.bin',raw),('records.json',info),('candidate.json',dict(schema_version=1,windows=[],data_windows=[row]))]:
        if isinstance(content,dict):
            content=(json.dumps(content,indent=2)+'\n').encode()
        file=packet/name
        if file.exists(): assert file.read_bytes()==content
        else: file.write_bytes(content)

with tempfile.TemporaryDirectory(dir='work') as tmp:
    subprocess.run(['bash',str(packet/'build.sh'),tmp],check=True)
    check(Path(tmp))
