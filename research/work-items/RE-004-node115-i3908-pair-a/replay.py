"""RE-004 #3908. Run from repo root. Parse ELF inputs, never execute the node."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as cs_version

if not __debug__:
    sys.exit("assertions required")
P = Path("research/work-items/RE-004-node115-i3908-pair-a")
W = Path("work/i3908-pair-a")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# SpotInfo, SideMap, header, element, end, error text, unsigned writer
CASES = [(0x2925e40, 0x2271760, 0x25e7940, 0x2293c30, 0x22997f0, 0x5f1362, 0x25e9c70),
         (0x3c43780, 0x41a5600, 0x3d50270, 0x41ce7d0, 0x41d3f60, 0x7c8089, 0x3d517e0)]
SLOT, FREE, RESUME = 0x64df4a0, 0x635de30, 0x63f0a50
ERR = b"expected i8 and bytes"
SPEC = [(0x5a,4,"write_array_len"), (0xa5,4,"serialize_element"),
        (0xc3,4,"serialize_element"), (0xd7,4,"finish"), (0x101,9,"_rjem_sdallocx"),
        (0x11c,2,".rodata."), (0x158,9,"_rjem_sdallocx"), (0x160,4,"_Unwind_Resume")]
u = struct.unpack_from
sha = lambda b: hashlib.sha256(b).hexdigest()
md = Cs(CS_ARCH_X86, CS_MODE_64)


def sections(b):
    assert b[:6] == b'\x7fELF\x02\x01' and u('<H', b, 18)[0] == 62
    off, = u('<Q', b, 40)
    size, count, names = u('<HHH', b, 58)
    rows = [u('<IIQQQQIIQQ', b, off+i*size) for i in range(count)]
    def string(idx, n):
        pos = rows[idx][4]+n
        return b[pos:b.find(b'\0',pos)].decode()
    return {string(names,r[0]): (i, r) for i,r in enumerate(rows)}, string


def extract(obj):
    sec, string = sections(obj)
    def data(r):
        return obj[r[4]:r[4]+r[5]]
    sym = sec['.symtab'][1]
    names = {i:name for name,(i,r) in sec.items()}
    symbols = list(struct.iter_unpack('<IBBHQQ',data(sym)))
    def name(row):
        return string(sym[6],row[0]) if row[0] else names[row[3]]
    root, = [s for s in symbols if s[1]&15 == 2 and '8side_map17h' in name(s)]
    section = names[root[3]]
    code = data(sec[section][1])
    assert section.startswith('.text.') and root[4:] == (0,356) and len(code) == 356
    rela = sec['.rela'+section][1]
    assert rela[6:8] == (sec['.symtab'][0],root[3])
    rows = []
    for off,info,add in struct.iter_unpack('<QQq',data(rela)):
        ref = symbols[info>>32]
        typ = info & 0xffffffff
        if typ == 2:
            assert ref[4] == 0 and data(sec[names[ref[3]]][1]) == ERR
        rows.append(dict(offset=off, width=4, type=typ, addend=add, symbol=name(ref)))
    return name(root),code,rows


def place(raw, relocs, va, refs):
    assert len(raw) == 356
    out = bytearray(raw)
    for (off,typ,fragment),r,dst in zip(SPEC,relocs,refs,strict=True):
        assert (r['offset'],r['width'],r['type'],r['addend']) == (off,4,typ,-4)
        assert fragment in r['symbol'] and raw[off:off+4] == bytes(4)
        struct.pack_into('<i',out,off,dst+r['addend']-(va+off))
    return bytes(out)


def body(start, size):
    _,r = sec['.text']
    assert r[2]&4 and r[3] <= start < start+size <= r[3]+r[5]
    file = start-r[3]+r[4]
    code = elf[file:file+size]
    # Binary search the signed data-relative .eh_frame_hdr table, then decode
    # the actual FDE's signed PC-relative initial_location and address_range.
    h = sec['.eh_frame_hdr'][1]
    assert h[3] == h[4] and elf[h[4]:h[4]+4] == bytes.fromhex('011b033b')
    lo,hi = 0,u('<I',elf,h[4]+8)[0]
    while lo < hi:
        mid = (lo+hi)//2
        if u('<i',elf,h[4]+12+8*mid)[0]+h[3] < start:
            lo = mid+1
        else:
            hi = mid
    key,ptr = u('<ii',elf,h[4]+12+8*lo)
    f = ptr+h[3]
    eh = sec['.eh_frame'][1]
    assert start == key+h[3] and eh[3] == eh[4] and eh[3] <= f < eh[3]+eh[5]
    length,prev,initial,extent = u('<IIii',elf,f)
    cie = f+4-prev
    assert cie in (eh[3], eh[3]+0x39672c) and elf[cie+(16 if cie==eh[3] else 24)] == 0x1b
    assert (f+8+initial,extent) == (start,size)
    ins = list(md.disasm_lite(code,start))
    assert sum(x[1] for x in ins)==size
    starts = {i[0] for i in ins}
    for site,_,m,op in ins:
        if m.startswith("j") and int(op,16) not in starts:
            assert (start,site,m,int(op,16)) == (FREE,0x635ded0,'jmp',0x635c6d0)
    return code,dict(va=hex(start),end=hex(start+size),file=hex(file),fde=hex(f),
                     frame=elf[f:f+4+length].hex(),instructions=len(ins),sha256=sha(code))


def relative(code,va,off):
    return va+off+4+u('<i',code,off)[0]


def registry():
    idx = json.loads(Path('research/byte-windows.json').read_bytes())
    wanted = {FREE, *(n for row in CASES for n in row)}
    keys = [str(n).encode() for n in wanted]
    def windows():
        yield from idx['windows']
        for path in idx['shards']:
            block = Path(path).read_bytes()
            if any(k in block for k in keys):
                yield from json.loads(block)['windows']
    return {r['start']:r for r in windows() if r['start'] in wanted}


def check(case):
    caller,va,header,element,end,msg,uint = case
    if va in reg:
        assert reg[va]['source'] == dict(path=(P/'body.bin').as_posix(), encoding='binary', offset=0, length=356,
                                         body_sha256=sha(raw))
    target, record = body(va,356)
    parent, parent_rec = body(caller,325)
    assert reg[caller]['target_body_sha256'] == sha(parent)
    assert 'SpotInfo' in reg[caller]['label']
    # Check the complete archived Rust caller as well as the linked xref.
    wave = P.parent/'RE-004-i3908-assets-rmp-serializers-wave3'
    prior = json.loads((wave/'records.json').read_bytes())['records'][4]
    i = prior['source_offset']
    source = (wave/'bodies.bin').read_bytes()[i:i+325]
    assert prior['symbol']=='ser_spot_info_325' and sha(source)==prior['source_body_sha256']
    mask = {r['offset']+k for r in prior['relocations'] for k in range(r['width'])}
    assert len(mask)==40 and all(a==b or i in mask for i,(a,b) in enumerate(zip(source,parent,strict=True)))
    assert parent[0x96:0x99]==b'\x48\x8d\x15' and parent[0xa2:0xa7]==b'\xb9\x07\0\0\0'
    text = relative(parent,caller,0x99)
    assert elf[text:text+7]==b'SideMap'
    assert parent[0xad]==0xe8 and relative(parent,caller,0xae)==va
    assert parent[0x65]==0xe8 and relative(parent,caller,0x66)==header
    parent_rec.update(call=hex(caller+0xad),name_va=hex(text),xref=parent[0x96:0xb2].hex(),
                      id=reg[caller]['id'],rust_sha256=sha(source))
    helpers = {}
    for dest,role in [(header,'write_array_len'),(element,'serialize_element'),(end,'SerializeTuple'),(FREE,'sdallocx')]:
        item=reg[dest]
        assert role in item['label']
        part,meta=body(dest,item['end']-dest)
        assert sha(part)==item['target_body_sha256']
        helpers[role]=dict(id=item['id'],va=hex(dest),sha256=sha(part),fde=meta['fde'])
        if dest==element:
            for off,to in [(0x45,header),(0x8c,uint),(0xd5,uint)]:
                assert part[off]==0xe8 and relative(part,element,off+1)==to
    assert elf[msg:msg+len(ERR)]==ERR
    refs=[header,element,element,end,SLOT,msg,SLOT,RESUME]
    def matches(candidate, destinations):
        return place(raw,relocs,va,destinations) == candidate
    assert matches(target, refs)
    placed=place(raw,relocs,va,refs)
    for i in range(len(target)):
        corrupt=bytearray(target)
        corrupt[i]^=1
        assert not matches(corrupt,refs)
    for i in range(len(refs)):
        wrong=refs.copy()
        wrong[i]+=8
        assert not matches(target,wrong)
    equal=sum(a==b for a,b in zip(raw,target,strict=True))
    print(f'{va:#x} <- {caller+0xad:#x} raw {equal}/356 outside RELA 324/324 placed 356/356')
    print('rejected 356 single-bit target changes and 8 wrong destinations')
    return dict(**record,caller=parent_rec,helpers=helpers,uint_call_target=hex(uint),
                raw_equal=equal,non_reloc_diffs=0,placed_equal=356,
                destinations=list(map(hex,refs)),target_hex=target.hex(),placed_sha256=sha(placed))


def run(*args):
    print('+',*args,flush=True)
    return subprocess.check_output(args)


assert sys.argv[1:] in ([],['--record'])
W.mkdir(parents=True,exist_ok=True)
os.environ.update(TMPDIR=str(W.resolve()),LC_ALL='C')
print(P.name, SHA, 'Python',sys.version.split()[0],'Capstone',cs_version)
version=run('rustc','+1.95.0','-vV').decode()
assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in version and 'host: x86_64-unknown-linux-gnu' in version
print(version.strip())
with NODE.open('rb') as file:
    elf=mmap.mmap(file.fileno(),0,access=mmap.ACCESS_READ)
assert sha(elf)==SHA
assert sha((P.parent/'RE-001-foundation-entry-2dba5e0/allocator.rs').read_bytes()) == (
    '62e43e929a45366c37e13d849e86f9ed357c063ad9d92d0c4369c6bc764c4aa4')
sec,string=sections(elf)
def relocation(section,addr):
    r=sec[section][1]
    entry,=[t for t in struct.iter_unpack('<QQq',elf[r[4]:r[4]+r[5]]) if t[0]==addr]
    return entry[1:]
assert relocation('.rela.dyn',SLOT)==(8,FREE)
plt=sec['.plt'][1]
pos=RESUME-plt[3]+plt[4]
assert elf[pos:pos+2]==b'\xff\x25'
slot=relative(elf[pos:pos+6],RESUME,2)
info,add=relocation('.rela.plt',slot)
sym=sec['.dynsym'][1]
assert info&0xffffffff==7 and add==0 and string(sym[6],u('<I',elf,sym[4]+24*(info>>32))[0])=='_Unwind_Resume'
reg=registry()
flags=['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=1',str(P/'side.rs')]
a,b=[run(*flags,'--crate-type=lib','--emit=obj=-') for _ in range(2)]
assert a==b
symbol,raw,relocs=extract(a)
print('two equal objects',sha(a))
records=[check(c) for c in CASES]
for bad,rows in [(raw[:-1],relocs),(raw,[dict(relocs[0],addend=0),*relocs[1:]])]:
    try:
        place(bad,rows,0,[0]*8)
    except AssertionError:
        continue
    raise AssertionError('accepted bad extent or addend')
print('rejected truncation and wrong addend')
with tempfile.TemporaryDirectory(dir=W) as tmp:
    test=tmp+'/test'
    print('+',*flags,'--test -o <tmp>/test',flush=True)
    subprocess.run([*flags,'--test','-o',test],check=True)
    print('+ <tmp>/test --test-threads=1',flush=True)
    subprocess.run([test,'--test-threads=1'],check=True)
result=dict(target=SHA,symbol=symbol,object_sha256=sha(a),source_body_sha256=sha(raw),
            relocations=relocs,windows=records,allocator_got=[hex(SLOT),hex(FREE)],
            unwind_plt=[hex(RESUME),hex(slot),'_Unwind_Resume'])
for name,data in [('body.bin',raw),('records.json',(json.dumps(result,indent=2)+'\n').encode())]:
    if '--record' in sys.argv:
        (P/name).write_bytes(data)
    assert (P/name).read_bytes()==data
print('PASS',len(records),'whole FDE comparisons, zero raw-equal, two placement matches')
