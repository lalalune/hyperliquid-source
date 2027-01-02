"""RE-001 #3929. Follow signed integer consumers back to Exchange.Locus.ust."""
from pathlib import Path
import sys
import json
import struct
import importlib.util
import capstone

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-ust-key'
PREFIX = 'node115-l1-ust-key-'
sys.path.insert(0,str(BASE/'RE-001-node115-l1-size-readers'))
from sizes import functions, control, sha, ctx, image, v, read, fs, dest
sys.path.insert(0,str(BASE/'RE-001-node115-l1-ownership'))
import inventory as inv

KEY = 0x41fe460
TABLE = 0x7c72f0
PARENT = 0x40630d0
FIELDS = ['ln','R','C','P','t','no','f','r','a','s']


def field(path):
    matches = []
    for p in path.glob('field.field.*.rcgu.o'):
        with p.open('rb') as stream:
            elf = ctx['ELFFile'](stream)
            text = elf.get_section_by_name('.text.user_key')
            if text is None:
                continue
            symtab = elf.get_section_by_name('.symtab')
            sym, = symtab.get_symbol_by_name('user_key')
            if not (sym['st_info']['type']=='STT_FUNC' and sym['st_value']==0):
                raise AssertionError()
            if not (sym['st_size']==len(text.data())==155):
                raise AssertionError()
            if not (elf.get_section(sym['st_shndx']).name==text.name):
                raise AssertionError()
            data = elf.get_section_by_name('.rodata.user_key')
            if not (data.data()==bytes(200)):
                raise AssertionError()
            def relocations(section,target):
                rel = elf.get_section_by_name('.rela'+section.name)
                for r in rel.iter_relocations():
                    ref = symtab.get_symbol(r['r_info_sym'])
                    if not (ref['st_value']==0 and elf.get_section(ref['st_shndx']).name==target.name):
                        raise AssertionError()
                    if not (r['r_info_type']==2):
                        raise AssertionError()
                    yield r['r_offset'],r['r_addend']
            if not (list(relocations(text,data))==[(52,-4)]):
                raise AssertionError()
            words = list(relocations(data,text))
            if not ([i for i,_ in words]==list(range(0,200,4))):
                raise AssertionError()
            frames = elf.get_section_by_name('.eh_frame').data()
            pc, = [r['r_offset'] for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if symtab.get_symbol(r['r_info_sym'])['st_shndx']==sym['st_shndx']
                   and r['r_info_type']==2 and r['r_addend']==0]
            fde = bytearray(frames[pc-8:pc+12])
            if not (struct.unpack_from('<II',fde)==(16,pc-4) and fde[8:12]==bytes(4)):
                raise AssertionError()
            a,c = fs[KEY]['fde'],fs[KEY]['cie']
            struct.pack_into('<Ii',fde,4,a+4-c,KEY-a-8)
            if not (frames[:24]==read(c,24) and fde==read(a,20) and fs[KEY]['lsda'] is None):
                raise AssertionError()
            matches.append((text.data(),words,frames[:24].hex(),fde.hex()))
    row, = matches
    return row


def integers(path):
    rows = list(functions(path))
    signed = []
    cases = [(0x3fbc6a0,'i64','5implsx',0x38db820,'3SziNt',1754),
             (0x3ef2dc0,'u64','5implsy',0x38db960,'2SzNt',1759)]
    for a,name,ty,fmt,suffix,n in cases:
        model, = [r for r in rows if 'deserialize_'+name in r[0] and 'StrRead' in r[0]
                  and ty in r[0] and len(r[1])==fs[a]['end']-a]
        reader, = [r for r in rows if '3qty' in r[0] and suffix in r[0] and len(r[1])==n]
        if not ((443,4,-4,model[0]) in reader[2]):
            raise AssertionError()
        formatter, = [r for r in rows if ty in r[0] and 'PrimitiveVisitor' in r[0]
                      and 'Expected3fmt' in r[0] and len(r[1])==25]
        signed.append((model,formatter,reader))
    return signed


def paired(left,right):
    pairs = integers(left)
    if not (pairs==integers(right)):
        raise AssertionError()
    report = []
    for (a,fmt,name),(model,formatter,reader) in zip(
            [(0x3fbc6a0,0x38db820,b'i64'),(0x3ef2dc0,0x38db960,b'u64')],pairs,strict=True):
        row = control(a,model)
        form = control(fmt,formatter)
        if not (len(row['fields'])==12 and read(dest(fmt,14),3)==name):
            raise AssertionError()
        tables = [x[1] for x in row['destinations'] if x[0] in (249,301,350,268,305,354)]
        if not (len(tables)==3 and tables[0]!=tables[1]==tables[2]):
            raise AssertionError()
        if not (all(read(t,24)==struct.pack('<QQQ',0,0,1) and image.relative[t+24]==fmt for t in tables)):
            raise AssertionError()
        report.append(dict(number=row,formatter=form,reader=reader[0],reader_size=len(reader[1]),
                           reader_sha256=sha(reader[1]),tables=tables))
        print(name.decode(),hex(a),len(model[1]),row['raw_equal'],*map(hex,tables),hex(fmt),hex(dest(fmt,14)))
    first,second = (r['number'] for r in report)
    if not ([x[1:] for x in first['fields']]==[x[1:] for x in second['fields']]):
        raise AssertionError()
    for r,peer in [(first,second),(second,first)]:
        a = r['start']
        buf = bytearray.fromhex(r['code'])
        changed = []
        for (off,d,_),(_,other,_) in zip(r['destinations'],peer['destinations'],strict=True):
            struct.pack_into('<i',buf,off,other-a-off-4)
            if d!=other:
                changed.append((off,d))
        if not (len(changed)==3 and buf.hex()!=r['target']):
            raise AssertionError()
        for off,d in changed:
            struct.pack_into('<i',buf,off,d-a-off-4)
        if not (buf.hex()==r['target']):
            raise AssertionError()
    return report


def ancestry():
    im,fdes,rows = inv.own.graph(2)
    if not (im.data==image.data):
        raise AssertionError()
    edges,inc,loc,names,slots,_ = inv.graph(im,dict(fdes),rows)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    def calls(p,a):
        return [hex(i.address) for i in md.disasm(read(p,fs[p]['end']-p),p)
                if i.mnemonic in ('call','jmp') and i.op_str==hex(a)]
    if not (inc[0x3fbc6a0]=={(b,'B') for b in (0x41fca90,0x41fcce0,0x41fcda0,0x4217720,PARENT)}):
        raise AssertionError()
    if not ((0x3ef2dc0,'B') in edges[PARENT]):
        raise AssertionError()
    if not ((0x3c2a060,'B') in edges[PARENT] and (0x42294e0,'V6480980+18') in edges[PARENT]):
        raise AssertionError()
    if not (read(dest(0x42294e0,14),16)==b'struct UserState'):
        raise AssertionError()
    if not (not slots[KEY] and not edges[KEY] and not loc[KEY]):
        raise AssertionError()
    links = []
    for chain in [[0x40908e0,0x4112920,0x3fc3510,0x470ab70,0x3f726a0,PARENT,KEY],
                  [0x199ce60,0x1ac8460,0x19742d0,0x2b4fbe0,0x1a71f20,0x18f74f0,0x1838680]]:
        for p,label in zip(chain,['Exchange','Locus']):
            if not (any(t.startswith('struct '+label+' with ') for _,t in names[p])):
                raise AssertionError()
        for i,(p,a) in enumerate(zip(chain,chain[1:])):
            sites = calls(p,a)
            if not (sites and (a,'B') in edges[p]):
                raise AssertionError()
            if i:
                if not (inc[a]=={(p,'B')}):
                    raise AssertionError()
            links.append([hex(p),hex(fs[p]['end']),hex(a),hex(fs[a]['end']),sites])
            print(*links[-1])
    if not (read(0x4112d25,2)==b'\x0f\x85' and dest(0x4112d25,2)==0x411523f):
        raise AssertionError()
    if not (read(dest(0x411523f,3),3)==b'ust' and dest(0x4112d59,2)==0x41132a3):
        raise AssertionError()
    if not (dest(0x41132c0,1)==0x3fc3510 and dest(0x4063380,1)==KEY):
        raise AssertionError()
    if not (dest(0x4063395,3)==0x7c071c):
        raise AssertionError()
    for i,key in enumerate(FIELDS):
        entry = 0x7c071c+struct.unpack('<i',read(0x7c071c+4*i,4))[0]
        cmp,jump = list(md.disasm(read(entry,20),entry))[:2]
        if not (cmp.mnemonic=='cmp' and jump.mnemonic in ('je','jne')):
            raise AssertionError()
        err = int(jump.op_str,16)
        if not (0x4064010<=err<=0x406406f and read(err,3)==b'\x48\x8d\x05'):
            raise AssertionError()
        text = dest(err,3)
        if not (read(text,len(key))==key.encode()):
            raise AssertionError()
        print(i,key,hex(entry),hex(err),hex(text))
    return links


def main(d,left,right):
    if not (sha(image.data)==v.TARGET_SHA256):
        raise AssertionError()
    print(v.TARGET_SHA256)
    code,words,cie,fde = field(d/'a')
    if not ((code,words,cie,fde)==field(d/'b')):
        raise AssertionError()
    t = read(KEY,155)
    if not (fs[KEY]['end']==KEY+155 and fs[KEY]['section']=='.text'):
        raise AssertionError()
    if not (dest(KEY,52)==TABLE and code[52:56]==bytes(4)):
        raise AssertionError()
    placed = code[:52]+struct.pack('<i',TABLE-4-KEY-52)+code[56:]
    if not (placed==t and sum(a==b for a,b in zip(code,t))==151):
        raise AssertionError()
    table = b''.join(struct.pack('<i',KEY+add-TABLE-i) for i,add in words)
    if not (table==read(TABLE,200)):
        raise AssertionError()
    for j in range(50):
        dst = TABLE+struct.unpack_from('<i',table,4*j)[0]
        ch = chr(67+j)
        if not (dst in range(KEY,KEY+155) and read(dst,2)==bytes([177,FIELDS.index(ch) if ch in FIELDS else 10])):
            raise AssertionError()
    def accepted(body,slots):
        return len(body)==155 and body[:52]==code[:52] and body[56:]==code[56:] and (
            KEY+56+struct.unpack_from('<i',body,52)[0]==TABLE and slots==table)
    if not (accepted(t,table)):
        raise AssertionError()
    for raw in (t,table):
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            if not (not (accepted(bad,table) if len(raw)==155 else accepted(t,bad))):
                raise AssertionError()
    if not (not accepted(t[:-1],table) and not accepted(t+b'\0',table)):
        raise AssertionError()
    print('placed',len(t),len(table),sha(t),sha(table))
    helpers = paired(left,right)
    links = ancestry()
    path = PACKET+'/windows.json'
    rels = [dict(offset=52,type=2,width=4,addend=-4,symbol='.rodata.user_key')]
    record = dict(start=KEY,end=KEY+155,target=t.hex(),source_offset=0,source_body_sha256=sha(code),
                  relocations=rels,cie=cie,fde=fde,table=TABLE,addends=words,placed_table=table.hex())
    window = dict(id=PREFIX+'41fe460',component='exchange',target='node115',
                  label='Exchange Locus.ust UserState field key via 0x40630d0 (0x41fe460)',
                  start=KEY,end=KEY+155,target_body_sha256=sha(t),
                  source=dict(path=PACKET+'/bodies.bin',encoding='binary',offset=0,length=155,body_sha256=sha(code)),
                  boundary_basis='Complete .text FDE and Rust STT_FUNC, single caller and all 50 jump slots',
                  source_kind='Rust 1.95.0 string match, inferred result type with boxed error stand-in',
                  evidence=path,relocations=dict(path=path,pointer=['records',0,'relocations']))
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET_SHA256),
               windows=[window],records=[record],chains=links,helpers=helpers)
    for name,buf in [('bodies.bin',code),('windows.json',(json.dumps(doc,indent=1)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(buf)
        if not ((HERE/name).read_bytes()==buf):
            raise AssertionError()
        print(name,sha(buf))


if __name__=='__main__':
    main(*map(Path,sys.argv[1:4]))
    if '--register' in sys.argv:
        if not (HERE==Path(PACKET).resolve()):
            raise AssertionError()
        spec = importlib.util.spec_from_file_location('ust_registration',
            BASE/'RE-006-node115-orderbook-fde-rebuild/register.py')
        registrar = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(registrar)
        registrar.PACKET,registrar.PREFIX = PACKET,PREFIX
        registrar.DEFAULT_SHARD = 'research/byte-windows/fp-exchange.json'
        registrar.PINNED = ('README.md','trace.py','field.rs','windows.json','bodies.bin','compile.sh','retain.sh')
        registrar.main()
