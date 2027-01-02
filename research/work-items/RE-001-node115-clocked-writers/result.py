"""Independent check on the shared serde_core Result serializer. No registration."""
from census import (ELFFile, HERE, Image, SHA, TARGET, dest, eh_frame_records, io,
                    json, load_fdes, Path, re, read, sha, sys, unwind)

START=0x59f6ce0
ESC=('format_escaped_str_contents',0x50a3510)
SITES=[(b'Err',0x93a179),ESC,('diag..PayloadInner',0x5a72eb0),
       (b'Ok',0x93a177),ESC,('diag..Status',0x4faea70)]+[('do_reserve_and_handle',0x5963a10)]*9


def result(paths):
    found=[]
    for path in paths:
        elf=ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if ('serde_core3ser5impls' in sym.name and 'result..Result' in sym.name
                    and '9serialize17' in sym.name and sym['st_info']['type']=='STT_FUNC'):
                sec=elf.get_section(sym['st_shndx'])
                if not (sym['st_value']==0 and sym['st_size']==sec.data_size):
                    raise AssertionError()
                found.append((elf,sec,sym.name))
    one,=found
    return one


def compare(root):
    img=Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    ends=dict(load_fdes(img.data))
    if not (ends[START]==START+691):
        raise AssertionError()
    row,=[r for r in eh_frame_records(img.data)[1] if r['start']==START]
    elf,sec,name=result((root/'result').glob('*.o'))
    raw=sec.data()
    target=read(img,START,691)
    if not (len(raw)==len(target)):
        raise AssertionError()
    symtab=elf.get_section_by_name('.symtab')
    fields=[]
    mask=set()
    for (role,d),rel in zip(SITES,elf.get_section_by_name('.rela'+sec.name).iter_relocations(),strict=True):
        off=rel['r_offset']
        sym=symtab.get_symbol(rel['r_info_sym'])
        kind=rel['r_info_type']
        if not (rel['r_addend']==-4 and raw[off:off+4]==bytes(4)):
            raise AssertionError()
        if isinstance(role,bytes):
            if not (kind==2 and raw[off-3:off]==bytes.fromhex('488d35')):
                raise AssertionError()
            if not (sym['st_size']==len(role) and not sym['st_value']):
                raise AssertionError()
            if not (elf.get_section(sym['st_shndx']).data()==role==read(img,d,len(role))):
                raise AssertionError()
        else:
            if not (kind==4 and raw[off-1]==0xe8 and role in sym.name and d in ends):
                raise AssertionError()
        fields.append(dict(offset=off,type=kind,addend=-4,destination=d,
                           symbol=re.sub(r'\.llvm\.\d+$','',sym.name)))
        mask.update(range(off,off+4))
    if not (len(mask)==60):
        raise AssertionError()
    def check(body):
        return len(body)==691 and all(i in mask or x==body[i] for i,x in enumerate(raw)) and all(
            dest(body,START,r['offset'])==r['destination'] for r in fields)
    if not (check(target) and not check(target[:-1]) and not check(target+b'\0')):
        raise AssertionError()
    for i in range(691):
        bad=bytearray(target)
        bad[i]^=1
        if not (not check(bad)):
            raise AssertionError()
    negative=result((root/'target/release/deps').glob('hl-*.node-*.o'))[1].data()
    differences=[i for i,(x,y) in enumerate(zip(raw,negative,strict=True)) if x!=y and i not in mask]
    if not (len(differences)==1):
        raise AssertionError()
    sites=[]
    for a,pc in [(0x50e8120,0x50e8292),(0x50e8540,0x50e8765)]:
        call=read(img,pc,5)
        if not (a<=pc and pc+5<=ends[a] and call[0]==0xe8 and dest(call,pc,1)==START):
            raise AssertionError()
        sites.append([a,pc,call.hex()])
    if not (not row['lsda']):
        raise AssertionError()
    return dict(sha256=SHA,start=START,end=ends[START],symbol=name,fields=fields,sites=sites,
                source=raw.hex(),target=target.hex(),frame=unwind(img,elf,sec,row),
                raw_equal=sum(x==y for x,y in zip(raw,target)),negative=negative.hex(),different=differences)


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    report=compare(Path(sys.argv[1]))
    print(SHA,hex(START),'raw',report['raw_equal'],'fixed 631/631, negative differs at',report['different'])
    out=HERE/'result.json'
    if sys.argv[2:]==['--write']:
        out.write_text(json.dumps(report,indent=2)+'\n')
    else:
        if not (json.loads(out.read_bytes())==report):
            raise AssertionError()
