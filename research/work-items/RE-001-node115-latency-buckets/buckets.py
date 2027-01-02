"""RE-001 #3929. Follow the object calls from the latency serializer. MIT."""
import io
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-consensus-error-fields')
from verify import (Image, SHA, TARGET, read, sha, load_fdes, eh_frame_records, inv, ELFFile,
                    data, ref_name, location, relocs, dest, unwind, PANIC)

P, A, U, T = 0x1548f40, 0x159bf00, 0x1599300, 0x2ec8740
STAMP, UINT, FLOAT, MAYBE, BOOL = 0x159ca40, 0x159b710, 0x159c0f0, 0x159c4f0, 0x159b8a0
RES, ESC, CP, PAN, LOC, BAD = 0x14cac50, 0x159cbe0, 0x64df508, 0x468998, 0x6400190, 0x64df730
TIME = 0x1598e80
KEYS = 'time total_n total_mean n_buffer work_frac mean med p90 p95 max std_dev bucket_mean bucket_work_frac bucket_n bucket_n_orig'.split()
VALUES = [STAMP,UINT,FLOAT,UINT,MAYBE]+[FLOAT]*6+[MAYBE]*2+[A,A]
TAIL = [PAN,LOC,BAD]
REAL = [ESC,0x64e13d0,CP]+TAIL+[RES]*6
LAYOUT = {
    P: [v for pair in zip(KEYS,VALUES,strict=True) for v in pair]+[0x1554100,'}',0x153d250,0x64e0b08,RES],
    0x1554100: ['is_subsampled',BOOL,0x64e0b08],
    STAMP: [ESC,TIME]+TAIL+[RES]*4,
    UINT: [ESC,U]+TAIL+[RES]*4,
    FLOAT: REAL, MAYBE: REAL, BOOL: [ESC]+TAIL+[RES]*6,
    A: [ESC,U]+TAIL+[RES]*5,
    U: [0x468b6a]*3+[CP,RES,0x63ffe80,0x64df848,0x63ffe80,0x64df520],
    ESC: [0x64e13d8,0x64e13e0,CP,0x64e13e0,RES,RES,0x64e13e0,RES,CP,RES],
    0x153d250: [CP,RES],
    RES: [0x64df498,0x14cab60,0x64df498],
    0x14cab60: [0x64df580,0x64df588,0x64df590,0x64df480]
}
SLOTS = {
    0x64e0b08: ('Error6syntax',0x5c54800), BAD: ('panicking5panic',0x1680e60),
    0x64e13d0: ('write_to_zmij_buffer',0x5d0e4c0),
    0x64df848: ('panic_const_sub_overflow',0x1681e40), 0x64df520: ('panic_const_add_overflow',0x1681da0),
    0x64e13d8: ('ser6ESCAPE',0x946dcc), 0x64e13e0: ('HEX_DIGITS',0x946ecc),
    0x64df498: ('raw_vec12handle_error',0x141e264),
    0x64df580: ('_rjem_rallocx',0x635a790), 0x64df588: ('_rjem_realloc',0x635a7a0),
    0x64df590: ('_rjem_mallocx',0x63577f0), 0x64df480: ('_rjem_malloc',0x6355830)
}
ROLES = {TIME:'11collect_str', U:'13serialize_u64', ESC:'format_escaped_str_contents', RES:'do_reserve_and_handle',
         0x14cab60:'finish_grow', 0x153d250:'extend_from_slice', 0x1554100:'SerializeStruct$GT$15serialize_field',
         **{k:'SerializeMap15serialize_entry' for k in set(VALUES+[BOOL])}}


def objects(folder):
    out = {}
    for p in sorted(folder.glob('*.o')):
        e = ELFFile(io.BytesIO(p.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and s['st_size']:
                if 'drop_in_place' in s.name:
                    continue
                sec = e.get_section(s['st_shndx'])
                if not (s.name not in out and s['st_value']==0 and sec.data_size==s['st_size']):
                    raise AssertionError()
                out[s.name] = e,sec
    name, = [n for n in out if 'diag..Latency$GT$9serialize' in n]
    return out,name


def itoa(img,e,s):
    src = data(e,s)
    r, = e.get_section_by_name('.rela'+e.get_section(s['st_shndx']).name).iter_relocations()
    if not (r['r_offset']==s['st_value'] and r['r_info_type']==1):
        raise AssertionError()
    base=e.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    i=base['st_value']+r['r_addend']
    path=e.get_section(base['st_shndx']).data()[i:i+int.from_bytes(src[8:16],'little')]
    loc=read(img,0x63ffe80,24)
    destpath=read(img,img.relative[0x63ffe80],int.from_bytes(loc[8:16],'little'))
    if not (path==b'itoa-1.0.11/src/lib.rs' and destpath.endswith(b'/itoa/src/lib.rs')):
        raise AssertionError()
    if not (src[16:]==loc[16:]==struct.pack('<II',224,1)):
        raise AssertionError()
    return dict(path=path.decode(),target_path=destpath.decode(),line_column=[224,1])


def tables(img):
    e=ELFFile(io.BytesIO(img.data))
    _,off,n=img.sections['.rela.dyn']
    info,=[i for p,i,x in struct.iter_unpack('<QQq',img.data[off:off+n]) if p==CP and x==0]
    if not (info & 0xffffffff==6 and e.get_section_by_name('.dynsym').get_symbol(info>>32).name=='memcpy'):
        raise AssertionError()
    esc=bytearray(256)
    esc[:32]=b'u'*32
    esc[8:14]=b'btnufr'
    esc[34]=34
    esc[92]=92
    if not (read(img,0x946dcc,256)==esc and read(img,0x946ecc,16)==b'0123456789abcdef'):
        raise AssertionError()


def compare(img,frames,objs,names,a):
    e,sec=objs[names[a]]
    raw=sec.data()
    if not (len(raw)==frames[a]['end']-a):
        raise AssertionError()
    t=read(img,a,len(raw))
    fields=[]
    mask=set()
    for (o,k,s),expected in zip(relocs((e,sec)),LAYOUT[a],strict=True):
        d=dest(t,a,o)
        row=dict(offset=o,kind=k,destination=d,addend=-4)
        if not (raw[o:o+4]==bytes(4)):
            raise AssertionError()
        if isinstance(expected,str):
            if not (k==2 and data(e,s)==expected.encode()==read(img,d,len(expected))):
                raise AssertionError()
            row['literal']=expected
        else:
            if not (d==expected):
                raise AssertionError((hex(a),hex(o),hex(d),hex(expected)))
            if d in (PAN,0x468b6a):
                literal=PANIC if d==PAN else ''.join(f'{v:02}' for v in range(100)).encode()
                if not (k==2 and data(e,s)==literal==read(img,d,len(literal))):
                    raise AssertionError()
                row['literal']=literal.decode()
            elif d in (LOC,0x63ffe80):
                if not (k==2):
                    raise AssertionError()
                row.update(location(img,e,s,d) if d==LOC else itoa(img,e,s))
            else:
                name=ref_name(e,s)
                row['symbol']=name
                if d==CP:
                    if not (k==9 and name=='memcpy'):
                        raise AssertionError()
                elif d in SLOTS:
                    role,to=SLOTS[d]
                    if not (k==9 and role in name and img.relative[d]==to):
                        raise AssertionError()
                    row['relative']=to
                else:
                    if not (k==4 and raw[o-1] in (0xe8,0xe9) and ROLES[d] in name):
                        raise AssertionError()
                    if not (names.setdefault(d,name)==name and name in objs):
                        raise AssertionError()
        fields.append(row)
        mask.update(range(o,o+4))
    if not (len(mask)==4*len(fields)):
        raise AssertionError()
    def valid(b,base=a):
        return len(b)==len(raw) and all(i in mask or v==b[i] for i,v in enumerate(raw)) and all(
            dest(b,base,f['offset'])==f['destination'] for f in fields)
    if not (valid(t) and not valid(t[:-1]) and not valid(t+b'\0')):
        raise AssertionError()
    for i in range(len(t)):
        bad=bytearray(t)
        bad[i]^=1
        if not (not valid(bad)):
            raise AssertionError()
    if a==A:
        twin=read(img,T,len(t))
        if not (all(i in mask or v==twin[i] for i,v in enumerate(raw)) and not valid(twin,T)):
            raise AssertionError()
    return dict(start=a,end=a+len(t),symbol=names[a],raw=sum(x==y for x,y in zip(raw,t)),
                fixed=len(t)-len(mask),fields=fields,source=raw.hex(),target=t.hex(),
                frame=unwind(img,e,sec,frames[a]))


def run(root):
    img=Image(TARGET.read_bytes())
    tables(img)
    ends=dict(load_fdes(img.data))
    frames={r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1] if r['start'] in LAYOUT}
    objs,parent=objects(root/'positive')
    names={P:parent}
    print('node 115',SHA)
    rows={}
    for a in LAYOUT:
        r=compare(img,frames,objs,names,a)
        print(hex(a),r['end']-a,'raw',r['raw'],'fixed',r['fixed'],'fields',len(r['fields']))
        rows[a]=r
    if not (len(names)==len(set(names.values()))==14):
        raise AssertionError()
    time=objs[names[TIME]][1].data()
    if not ((len(time),ends[TIME]-TIME)==(306,323)):
        raise AssertionError()
    neg,key=objects(root/'negative')
    elf,sec=neg[key]
    if not (sec.data()==objs[parent][1].data()):
        raise AssertionError()
    bad,={ref_name(elf,s) for o,k,s in relocs(neg[key]) if o in (0x2ae,0x2d8)}
    signed=neg[bad][1].data()
    if not (len(signed)==939 and bad!=names[A]):
        raise AssertionError()
    twin=read(img,T,ends[T]-T)
    other=[dest(twin,T,f['offset']) for f in rows[A]['fields']]
    if not (len(twin)==483 and sum(x!=y for x,y in zip(other,LAYOUT[A],strict=True))==9):
        raise AssertionError()
    print('signed writer',len(signed),'time',len(time),ends[TIME]-TIME,'twin differs at 9 fields')
    print('sum',len(rows),sum(r['end']-a for a,r in rows.items()),sum(r['raw'] for r in rows.values()),
          sum(r['fixed'] for r in rows.values()),sum(len(r['fields']) for r in rows.values()))
    return dict(sha256=SHA,records=list(rows.values()),time=dict(start=TIME,symbol=names[TIME],source=time.hex(),
                target=read(img,TIME,323).hex()),signed=dict(symbol=bad,source=signed.hex()),
                twin=dict(start=T,fields=other,target=twin.hex()))


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    text=json.dumps(run(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    output=HERE/'comparison.json'
    if sys.argv[2:]==['--write']:
        output.write_text(text)
    else:
        if not (output.read_text()==text):
            raise AssertionError()
