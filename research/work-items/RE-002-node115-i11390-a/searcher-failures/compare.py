"""Place core search and diagnostics against Linux x86-64 #115, statically."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
from subprocess import check_output
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records


def require(ok):
    if not ok:
        raise ValueError('comparison failed')


def check(tag, raw, placed, target):
    require(len(raw) == len(target) and placed == target)
    for k in range(len(target)):
        bad = bytearray(placed)
        bad[k] ^= 1
        require(bad != target)
    print(tag, sum(a == b for a,b in zip(raw,target)), len(raw),
          sha256(target).hexdigest(), raw.hex(), target.hex())


node = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(node).hexdigest()
require(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
print('RE-002 #11390 Linux x86-64 #115',digest)
print(check_output(['rustc','-Vv']).decode().strip())
lib = Path(check_output(['rustc','--print','target-libdir']).decode().strip())
archive, = sorted(lib.glob('libcore-*.rlib'))
member, = [x for x in check_output(['ar','t',archive]).decode().splitlines() if x.endswith('.o')]
data = check_output(['ar','p',archive,member])
require(sha256(data).hexdigest() == 'd9de26ab4919f58f58b75e9030a0d3fe3e5e9a249cdb79aa9cfd1ab639b29cba')
print(archive.name,sha256(archive.read_bytes()).hexdigest(),member,sha256(data).hexdigest())
src = ELFFile(BytesIO(data))
sec = list(src.iter_sections())
rels = {s['sh_info']:s for s in sec if s['sh_type']=='SHT_RELA'}
sym = src.get_section_by_name('.symtab')
eh = src.get_section_by_name('.eh_frame').data()
refs = list(src.get_section_by_name('.rela.eh_frame').iter_relocations())
elf = ELFFile(BytesIO(node))
text, ro, area, got, dyn = (elf.get_section_by_name(n) for n in
                            ('.text','.rodata','.data.rel.ro','.got','.dynsym'))
_, frames = eh_frame_records(node)
fde = {f['start']:f for f in frames}
rows = list(iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()))
rodata = ro.data()
require(ro['sh_addr']==ro['sh_offset'])


def symbol(r):
    return sym.get_symbol(r['r_info_sym'])


def code(pc):
    f = fde[pc]
    bias = text['sh_addr']-text['sh_offset']
    require(text['sh_addr']<=pc<f['end']<=text['sh_addr']+text['sh_size'])
    return node[pc-bias:f['end']-bias]


def record(buf,k):
    return buf[k:k+4+unpack_from('<I',buf,k)[0]]


def frame(i,pc):
    r, = [r for r in refs if symbol(r)['st_shndx']==i]
    require(r['r_info_type']==2 and r['r_addend']==symbol(r)['st_value']==0)
    pos = r['r_offset']-8
    raw = record(eh,pos)
    require(raw[8:17]==pack('<IIB',0,len(code(pc)),0))
    cie = record(eh,pos+4-unpack_from('<I',raw,4)[0])
    f = fde[pc]
    a,b = f['fde'],f['cie']
    require(not f['lsda'] and record(node,b)==cie)
    print('FRAME',hex(pos),hex(a),hex(b),cie.hex())
    check('FDE',raw,raw[:4]+pack('<Ii',a+4-b,pc-a-8)+raw[12:],record(node,a))


def slot(dest):
    choices = [x for x,t,v in rows if got['sh_addr']<=x<got['sh_addr']+got['sh_size']
          and t==8 and v==dest]
    if dest==0x1689420:
        for pc in (0x1680cbf,0x16817e0):
            hits = [x for x in choices if code(pc)[32:36]==pack('<i',x-pc-36)]
            print('DISPLAY',hex(pc),list(map(hex,choices)),list(map(hex,hits)))
            require(len(choices)==2 and hits==[0x64e0a98])
        choices = hits
    a, = choices
    print('RELATIVE',hex(a),hex(dest),len(code(dest)))
    return a


def place(i,pc,bindings):
    raw = sec[i].data()
    image = bytearray(raw)
    print('BODY',i,sec[i].name,hex(pc),hex(pc+len(raw)))
    for r in rels[i].iter_relocations():
        k,t = r['r_offset'],r['r_info_type']
        s = symbol(r)
        j = s['st_shndx']
        require(r['r_addend']==-4 and image[k:k+4]==bytes(4))
        if j==1050:
            start = s['st_value']
            lit = sec[j].data()[start:start+s['st_size']]
            require(t==2 and lit and rodata.count(lit)==1)
            a = ro['sh_addr']+rodata.index(lit)
            print('FORMAT',hex(a),lit.hex())
        else:
            require(s['st_value']==0)
            a = bindings[t,s.name if j=='SHN_UNDEF' else j]
        image[k:k+4] = pack('<i',a-pc-k-4)
        print('FIELD',k,t,j,s.name,hex(a),image[k:k+4].hex())
    check('TEXT',raw,image,code(pc))
    frame(i,pc)


base = area['sh_addr']
buf = area.data()
sites = {}
for i in range(1176,1186,2):
    raw = sec[i].data()
    r, = rels[i].iter_relocations()
    require(len(raw)==24 and (r['r_offset'],r['r_info_type'],symbol(r)['st_shndx'],
                              symbol(r)['st_value'])==(0,1,1050,0))
    n,line,col = unpack_from('<QII',raw,8)
    k = r['r_addend']
    path = sec[1050].data()[k:k+n]
    require(len(path)==n and path.endswith(b'/str/pattern.rs'))
    sites[i] = {x:v for x,t,v in rows if t==8 and base<=x<base+len(buf)
                and buf[x-base:x-base+24]==raw and node[v:v+n]==path}
    print('SITE',i,path.decode(),line,col,len(sites[i]))
starts = set.intersection(*[{x-24*k for x in sites[i]} for k,i in enumerate(sites)])
print('RUN',sorted(map(hex,starts)))
start, = starts
bcmp, = [x for x,t,v in rows if t&0xffffffff==6 and v==0 and dyn.get_symbol(t>>32).name=='bcmp']
bindings = {(9,'bcmp'):bcmp}
for k,i in enumerate(sites):
    a = start+24*k
    require([(x,t,v) for x,t,v in rows if a<=x<a+24]==[(a,8,sites[i][a])])
    print('LOCATION',i,hex(a),hex(sites[i][a]),sec[i].data().hex())
    bindings[2,i] = a
for i,a in [(304,0x1680cbf),(363,0x16817e0),(905,0x1689420),(323,0x1680e80)]:
    bindings[9,i] = slot(a)
caller = 0x5cac060
require(code(caller)[131:137]==b'\xff\x15'+pack('<i',slot(0x167ff90)-caller-137))
print('CALL',hex(caller+131),code(caller)[131:137].hex())
place(271,0x167ff90,bindings)
place(304,0x1680cbf,bindings)
place(363,0x16817e0,bindings)
print('PASS all code and frame bytes individually mutated')
