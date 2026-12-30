"""MIT. RE-008 #3928. Check exception dispatch in three nested epoch iterators."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
from elftools.elf.elffile import ELFFile

prior = Path(__file__).resolve().parent.parent/'writer-history-unwind'
with contextlib.redirect_stdout(io.StringIO()) as log:
    w = runpy.run_path(str(prior/'check.py'))
assert log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8")
r,node,out,md = (w[k] for k in ('r','node','out','md'))
record,target,word,relocs,compare,uleb = (w[k] for k in ('record','target','word','relocs','compare','uleb'))
print('RE-008 #3928 #115',r['DIGEST'],'writer replay',r['sha'](log.getvalue().encode()))
levels = {0x3906900:(0x3932f61,0x2d31c0),0x3909890:(0x3934ce8,0x2d32c4),
          0x3905690:(0x452bec6,0x2d315c)}
for va,(site,lsda) in levels.items():
    call = node.read(site,5)
    assert call[0]==232 and site+5+word(call,1)==va
    print('caller',hex(site),call.hex(),hex(va))
    r['RANGES'][hex(va)] = (va,938)
frames = node.fdes()
free,unwrap = 0x64df4a0,0x64df830
assert node.relative(free)==0x635de30 and node.relative(unwrap)==0x1680c10
dest = [free]*4+[0x646ebc0,unwrap,0x646ec38,unwrap]
for crate in ('ty','writer'):
    text = (out/(crate+'.rs')).read_bytes()
    args = ['rustc','+1.95.0','--edition=2024','--crate-type=rlib','-Copt-level=3',
            '-Coverflow-checks=yes','-Ccodegen-units=2','-Crelocation-model=pie']
    if crate=='writer':
        args += ['--extern','ty=libty.rlib']
    args += [crate+'.rs','-o','lib'+crate+'.rlib']
    print(r['sha'](text),' '.join(args))
    subprocess.run(args,cwd=out,check=True)

def inspect(elf,name):
    text = '.text.'+name
    code = elf.get_section_by_name(text).data()
    refs = relocs(elf,text)
    print(name,code.hex(),refs)
    assert len(code)==938
    found = []
    for va in levels:
        placed = bytearray(code)
        for (p,k,b,s),d in zip(refs,dest,strict=True):
            assert b==-4 and code[p:p+4]==bytes(4)
            if d in (free,unwrap):
                assert k==9 and ('_rjem_sdallocx' if d==free else 'unwrap_failed') in s
            else:
                assert k==2
            struct.pack_into('<i',placed,p,d-va-p-4)
        if placed==node.read(va,938):
            found.append((va,placed))
    (a,placed), = found
    print(frames[a],node.read(a,938).hex())
    data = elf.get_section_by_name('.eh_frame').data()
    fields = relocs(elf,'.eh_frame')
    p, = [i for i,k,b,s in fields if (k,b,s)==(2,0,text)]
    off = p-8
    raw = record(data,off)
    base = off+4-word(raw,4)
    c,f,lsda = 0x103d604,int(frames[a]['fde_va'],16),levels[a][1]
    sec = '.gcc_except_table.'+name
    assert [x for x in fields if off<=x[0]<off+len(raw)]==[(p,2,0,text),(off+17,2,0,sec)]
    assert (base+19,2,0,'DW.ref.rust_eh_personality') in fields
    assert relocs(elf,'.data.DW.ref.rust_eh_personality')==[(0,1,0,'rust_eh_personality')]
    cie = record(data,base)
    common = bytearray(cie)
    struct.pack_into('<i',common,19,0x64efa28-c-19)
    compare('CIE',c,cie,target(c),common)
    assert raw[8:21]==struct.pack('<iiBi',0,938,4,0)
    expected = bytearray(raw)
    struct.pack_into('<ii',expected,4,f+4-c,a-f-8)
    struct.pack_into('<i',expected,17,lsda-f-17)
    compare('FDE',f,raw,target(f),expected)
    table = elf.get_section_by_name(sec).data()
    assert not relocs(elf,sec)
    compare('LSDA',lsda,table,node.read(lsda,len(table)),table)
    for other,(_,alternate) in levels.items():
        if other!=a:
            assert node.read(alternate,len(table))==table
            swapped = expected.copy()
            struct.pack_into('<i',swapped,17,alternate-f-17)
            assert swapped!=target(f)
            print('rejected identical table at',hex(alternate))
    assert table[:3]==bytes.fromhex('ffff01')
    length,pos = uleb(table,3)
    assert pos+length==len(table)
    rows = []
    while pos<len(table):
        entry = []
        for _ in range(4):
            v,pos = uleb(table,pos)
            entry.append(v)
        rows.append(tuple(entry))
    assert rows==[(0,908,0,0),(908,13,936,0),(921,17,0,0)]
    ins = list(md.disasm(placed,a))
    assert sum(i.size for i in ins)==938
    tail = [(i.address-a,i.mnemonic) for i in ins if i.address>=a+908]
    assert tail==[(908,'lea'),(915,'call'),(921,'ud2'),(923,'lea'),(930,'call'),(936,'ud2')]
    for i in ins[-6:]:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    for site,pad in [(915,936),(930,0)]:
        assert placed[site:site+2]==bytes.fromhex('ff15')
        assert a+site+6+word(placed,site+2)==unwrap
        selected, = [q for start,n,q,_ in rows if start<=site+5<start+n]
        assert selected==pad
        print('return PC minus one',hex(a+site+5),'pad',hex(a+pad) if pad else 'none')
    return a

hits = []
for member in w['ar']('t','libwriter.rlib').decode().splitlines():
    if member.endswith('.o'):
        elf = ELFFile(io.BytesIO(w['ar']('p','libwriter.rlib',member)))
        for s in elf.iter_sections():
            if s.name.startswith('.text.') and 'dying_next' in s.name:
                hits.append(inspect(elf,s.name[6:]))
assert sorted(hits)==sorted(levels)
print('PASS three iterator FDEs and LSDAs, six unwrap call sites')
