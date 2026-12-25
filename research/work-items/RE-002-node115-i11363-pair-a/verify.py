"""MIT. Rebuild the Chrono TLS binding at fixed #115 coordinates. Static reads only."""
import bisect
import hashlib
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys
from collections import namedtuple

sys.path.insert(0, 'tools')
from fde_extents import parse_cie

if not __debug__:
    raise SystemExit("run without -O")
P = Path(__file__).resolve().parent
W = Path('work/i11363-pair-a')
N = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NOW, WITH, KEY, GET, INIT, DROP = 0x16297a0, 0x16284d0, 0x6405998, 0x162aed0, 0x1629300, 0x16293a0
Sec = namedtuple('Sec', 'name type flags va off size link info align entsize')
sha = lambda b: hashlib.sha256(b).hexdigest()
i32 = lambda b, off: struct.unpack_from('<i', b, off)[0]
diff = lambda a, b: [i for i, (x,y) in enumerate(zip(a,b,strict=True)) if x != y]


class Elf:
    def __init__(self, path):
        self.path = path
        with path.open('rb') as f:
            b = self.b = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        assert b[:6] == b'\x7fELF\x02\x01' and b[18:20] == b'>\0'
        ph, sh = struct.unpack_from('<QQ', b, 32)
        ps, pn, ss, sn, ni = struct.unpack_from('<5H', b, 54)
        self.tls = [struct.unpack_from('<II6Q', b, ph+i*ps) for i in range(pn)
                    if i32(b, ph+i*ps) == 7]
        self.s = [Sec._make(struct.unpack_from('<II4QIIQQ', b, sh+i*ss)) for i in range(sn)]
        def name(k, pos):
            start = self.s[k].off + pos
            return b[start:b.find(b'\0', start)].decode()
        self.sec = {name(ni,s.name):s for s in self.s}
        self.sym = []
        if '.symtab' in self.sec:
            tab = self.sec['.symtab']
            self.sym = [(name(tab.link,n),t&15,k,v,z) for n,t,_,k,v,z in
                        struct.iter_unpack('<IBBHQQ', self.data(tab))]

    def data(self, s):
        assert s.type != 8
        return self.b[s.off:s.off+s.size]

    def find(self, token, kind):
        (row,) = [r for r in self.sym if token in r[0] and r[1] == kind and r[2]]
        return row

    def item(self, token, kind=2):
        n,_,k,v,z = self.find(token,kind)
        s = self.s[k]
        assert v == 0 and s.size == z
        (r,) = [j for j in self.s if j.type == 4 and j.info == k]
        rel = [(p,info&0xffffffff,self.sym[info>>32][0],a)
               for p,info,a in struct.iter_unpack('<QQq', self.data(r))]
        return n,self.data(s),rel

    def va(self, section, address, length):
        s = self.sec[section]
        i = address-s.va
        assert 0 <= i <= s.size-length and s.type != 8
        return self.b[s.off+i:s.off+i+length]


node = Elf(N)
assert sha(node.b) == SHA
tb = node.sec['.tbss']
assert (tb.type,tb.flags,tb.va,tb.size,tb.align) == (8,0x403,0x63f36c0,1632,16)
assert node.tls == [(7,4,0x63f0ba0,0x63f2ba0,0x63f2ba0,2848,4480,16)]
out = dict(sha256=SHA, PT_TLS=node.tls, tbss=tb._asdict(), frames={}, builds={}, witnesses={})


def frame(va):
    b = node.b
    h = node.sec['.eh_frame_hdr']
    eh = node.sec['.eh_frame']
    assert h.va == h.off and eh.va == eh.off and b[h.va:h.va+4] == bytes.fromhex('011b033b')
    row = lambda i:h.va+12+8*i
    idx = bisect.bisect_left(range(i32(b,h.va+8)), va, key=lambda i:h.va+i32(b,row(i)))
    assert h.va+i32(b,row(idx)) == va
    f = h.va+i32(b,row(idx)+4)
    c = f+4-i32(b,f+4)
    assert eh.va <= c < f < eh.va+eh.size and i32(b,c+4) == 0
    cie = parse_cie(b,c,c+8,c+4+i32(b,c),eh.va,eh.off)
    assert cie['fde_encoding'] == 0x1b and f+8+i32(b,f+8) == va
    size = i32(b,f+12)
    out['frames'][hex(va)] = dict(fde=hex(f),cie=hex(c),raw=b[f:f+4+i32(b,f)].hex(),
                                  length=size, file=hex(va-node.sec['.text'].va+node.sec['.text'].off))
    return node.va('.text',va,size)


# Bound the fit from separate users of the preceding byte and next TLS object.
left, right = frame(0x150bff0),frame(0x5cc96b0)[22:40]
assert left[:12].hex() == '64488b042500000000488d80' and left[16:] == b'\xc3'
assert right[:3].hex() == '48c7c0' and right[7:12].hex() == '6480780801'
lo, hi = i32(left,12)+1,i32(right,3)
objs = {}
for num in ('08','10','12','15'):
    paths = [next(Path((W/(r+'.path')).read_text().strip()).glob(f'probe.chrono.*-cgu.{num}.rcgu.o.rcgu.o'))
             for r in ('first','second')]
    assert paths[0] != paths[1] and paths[0].read_bytes() == paths[1].read_bytes()
    objs[num] = Elf(paths[0])
    out['builds'][num] = sha(objs[num].b)
unit = objs['15']
tls,_,k,v,size = unit.find('inner7TZ_INFO',6)
s = unit.s[k]
assert (s.type,s.flags,s.align,s.size,v,size) == (8,0x403,8,168,0,168)
fits = [p for p in range(lo,hi-size+1) if p%s.align == 0]
assert fits == [-1584]
base, = fits
out['placement'] = dict(left=left.hex(),right=right.hex(),bounds=[lo,hi],fits=fits,
                        symbol=tls,section=s._asdict(),offset=tb.size+base)
items = {NOW:objs['12'].item('local5Local3now'),WITH:objs['08'].item('LocalKey$LT$T$GT$4with'),
         GET:unit.item('FnOnce9call_once'),INIT:objs['10'].item('get_or_init_slow'),
         DROP:objs['10'].item('lazy7destroy')}
target = {a:frame(a) for a in items}
name = lambda a: items[a][0]
keyname, keybytes, keyrel = unit.item(items[NOW][2][1][2],1)
assert keyrel == [(0,1,name(GET),0)] and keybytes == node.va('.data.rel.ro',KEY,8) == bytes(8)
assert items[NOW][2][1:3] == [(32,2,keyname,-4),(50,4,name(WITH),-4)]
assert target[WITH][24:28] == bytes.fromhex('31ffff16')  # xor edi,edi; call [rsi]
assert items[GET][2] == [(4,23,tls,160),(23,23,tls,0),(43,23,tls,0),(48,4,name(INIT),-4)]
assert items[INIT][2][3] == (134,2,name(DROP),-4)
assert [r[2] for r in items[DROP][2]] == ['_rjem_je_sdallocx']*3
assert 'Cache' in items[WITH][2][0][2] and 'Cache6offset' in items[WITH][2][2][2]
assert [r[2] for r in items[INIT][2][1:3]] == ['memcpy']*2 and '8register' in items[INIT][2][4][2]
_,_,k,v,_ = objs['10'].find('.LCPI1_0',0)
assert items[INIT][2][0][2] == '.LCPI1_0'
assert objs['10'].data(objs['10'].s[k])[v:v+16] == node.va('.rodata',0x455a10,16)
dest = {NOW:[0x64e0990,KEY,WITH,0x64e1b68,0x44c722,0x6405590,0x64df6b8,0x46bc98,0x6405590,0x64df6b8],
        WITH:[0x64e1b60,0x64df508,0x162b390,0x64053a8,0x64e12e0,0x6405390,0x64e09a8,0x63f0a50],
        INIT:[0x455a10,0x64df508,0x64df508,DROP,0x64e0510],DROP:[0x64df4a0]*3,
        GET:[base,base,base,INIT]}
for a,(sym,raw,rels) in items.items():
    body = target[a]
    delta = diff(raw,body)
    mask = {p+i for p,_,_,_ in rels for i in range(4)}
    assert len(mask) == len(rels)*4
    def agrees(candidate):
        return set(diff(raw,candidate)) <= mask and all(
            t in (2,4,9,23) and i32(candidate,p) == d+add-(0 if t==23 else a+p)
            for (p,t,n,add),d in zip(rels,dest[a],strict=True))
    assert agrees(body)
    for i in range(len(body)):
        corrupt = bytearray(body)
        corrupt[i] ^= 1
        assert not agrees(corrupt)
    out['witnesses'][hex(a)] = dict(name=sym,object=raw.hex(),original=body.hex(),differences=delta,
        raw_equal=len(raw)-len(delta),outside_fields=len(raw)-len(mask),relocations=rels,destinations=dest[a])

wanted = {KEY:GET,0x64e0990:0x1629690,0x64e1b60:0x162c230,0x64df4a0:0x635de30,
          0x64e0510:0x5ca0d20,0x64e1b68:0x162ac40,0x64df6b8:0x1680e80,0x64e09a8:0x5c9d1c0,0x64e12e0:0x1680b70}
dyn = {a:(t,d) for a,t,d in struct.iter_unpack('<QQq',node.data(node.sec['.rela.dyn'])) if a in wanted or a==0x64df508}
assert dyn == {**{a:(8,d) for a,d in wanted.items()},0x64df508:((7<<32)|6,0)}
assert node.data(node.sec['.dynstr'])[i32(node.data(node.sec['.dynsym']),7*24):].startswith(b'memcpy\0')
out['dynamic'] = {hex(a):r for a,r in dyn.items()}
out['key'] = dict(symbol=keyname,raw=keybytes.hex(),relocations=keyrel)

# Link genuine Chrono sections only. Other .tbss storage is spacing.
lld = Path(subprocess.check_output(['rustc','+1.95.0','--print','target-libdir'],text=True).strip()).parent/'bin/rust-lld'
out['linker'] = subprocess.check_output([lld,'-flavor','gnu','--version'],text=True).strip()
out['links'] = {}
for label,shift,slow,key_va in [('fit',0,INIT,KEY),('left',-8,INIT,KEY),('right',8,INIT,KEY),
                                ('wrong_slow',0,INIT+16,KEY),('wrong_key',0,INIT,KEY+8)]:
    script = W/'tls.ld'
    script.write_text(f"""SECTIONS {{
 .text {GET:#x} : {{ KEEP(*(.text.*FnOnce9call_once*)) }}
 . = {tb.va:#x};
 .tbss : ALIGN({tb.align}) {{ . += {tb.size+base+shift}; *(.tbss.*) . = ADDR(.tbss) + {tb.size}; }}
 .data.rel.ro {key_va:#x} : {{ KEEP(*(.data.rel.ro.{keyname})) }}
 /DISCARD/ : {{ *(.eh_frame .data.DW.ref.*) }}
}}
""")
    path = W/(label+'.elf')
    subprocess.run([lld,'-flavor','gnu','--threads=1','-pie','--no-dynamic-linker','-T',script,
                    '--defsym='+name(INIT)+'='+hex(slow),'-e',hex(GET),'--gc-sections',unit.path,'-o',path],check=True)
    image = Elf(path)
    assert len(image.tls)==1 and image.tls[0][3:] == (tb.va,tb.va,0,tb.size,tb.align)
    assert image.find('inner7TZ_INFO',6)[3:] == (tb.size+base+shift,size)
    code = image.data(image.sec['.text'])
    got = image.data(image.sec['.rela.dyn'])
    assert got == struct.pack('<QQq',key_va,8,GET)
    assert image.data(image.sec['.data.rel.ro']) == keybytes
    delta = diff(code,target[GET])
    assert delta == ([4,23,43] if shift else [48,49] if slow!=INIT else [])
    assert (not delta and got == struct.pack('<QQq',KEY,*dyn[KEY])) == (label=='fit')
    out['links'][label] = dict(text=code.hex(),differences=delta,rela=got.hex(),PT_TLS=image.tls)

# The registered probe's state addend cannot place all three displacements together.
old = P.parent/'RE-002-node115-std-env-process-probe'
row = json.loads((old/'census.json').read_text())['records'][0]
assert row['start']==GET and row['target_body_sha256']==sha(target[GET])
assert (old/'bodies.bin').read_bytes()[:52] == items[GET][1]
def inferred(fields):
    return [i32(target[GET],r['offset'])-r['addend'] for r in fields if r['kind']==23]
before = inferred(row['relocations'])
assert before == [-1480,-1584,-1584]
after = [i32(target[GET],p)-add for p,t,_,add in items[GET][2] if t == 23]
assert after == [base]*3
out['placement']['implied_bases'] = after
out['baseline'] = dict(id=row['id'],fields=row['relocations'],implied_bases=before)
out['comparison'] = dict(fdes=len(items),bytes=sum(map(len,target.values())),
    raw_equal=sum(r['raw_equal'] for r in out['witnesses'].values()),
    outside_fields=sum(r['outside_fields'] for r in out['witnesses'].values()),
    single_bit_controls_rejected=sum(map(len,target.values())),
    linked_accessor_equal=len(target[GET]),tbss_extent=size,tbss_file_bytes=0)
print(json.dumps(out,indent=2,sort_keys=True))
