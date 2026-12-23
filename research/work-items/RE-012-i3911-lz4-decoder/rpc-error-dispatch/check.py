"""Static object dispatch comparison for RE-012 #3911."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, unpack_from, pack
from subprocess import check_output

import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('assertions required')
here = Path(__file__).resolve().parent
work = Path('work/lzproof')
digest = lambda data: sha256(data).hexdigest()
print('pyelftools', elftools.__version__, check_output(['rustc','+1.95.0','-V'],text=True).strip())


class Image:
    def __init__(self, path):
        raw = path.read_bytes()
        self.sha = digest(raw)
        self.section = ELFFile(BytesIO(raw)).get_section_by_name
        self.parts = {}
        for name in ['.text', '.rodata', '.data.rel.ro', '.eh_frame']:
            s = self.section(name)
            self.parts[name] = s['sh_addr'], s.data()
        rel = self.section('.rela.dyn')
        self.rel = {a:(v,rel['sh_addr']+24*i,pack('<QQq',a,t,v))
                    for i,(a,t,v) in enumerate(iter_unpack('<QQq',rel.data())) if t == 8}
        h = self.section('.eh_frame_hdr')
        base = h['sh_addr']
        assert h.data()[:4] == bytes.fromhex('011b033b')
        self.fde = {base+a:base+b for a,b in iter_unpack('<ii', h.data()[12:])}

    def read(self, a, n, section='.text'):
        base, raw = self.parts[section]
        assert 0 <= a-base <= len(raw)-n
        return raw[a-base:a-base+n]

    def body(self, a):
        f = self.fde[a]
        off, n = unpack_from('<iI', self.read(f+8,8,'.eh_frame'))
        assert f+8+off == a
        return self.read(a,n)

    def dest(self, a):
        return a+4+unpack_from('<i', self.read(a,4))[0]


node = Image(Path('artifacts/node/115/hl-node'))
assert node.sha == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115',node.sha)
assert node.body(0x477f8c0)[25:31] == bytes.fromhex('4883fa030f86')
assert node.dest(0x477f8df) == 0x477ffba
for call, target in [(0x477ffcb,0x4775f10),(0x4775f2e,0x4775d40)]:
    assert node.read(call,1) == b'\xe8' and node.dest(call+1) == target
    print('call',hex(call),node.read(call,5).hex(),hex(target),node.body(target).hex())
assert node.read(0x4775d45,3) == bytes.fromhex('488d05')
table = node.dest(0x4775d48)
assert table == 0x6496b38
print('prefix',node.read(0x477f8d9,10).hex(), node.read(0x477ffba,22).hex(),hex(table))

roles = ['object_drop','object_ref','object_boxed','object_downcast','object_drop_front','no_backtrace']
addresses = [0x477a940,0x47759f0,0x4775a40,0x4775b10,0x477aa80,0x4775a30]
lazy = node.dest(0x4775dde)
assert lazy == 0x47795c0 and node.rel[0x64df4a0][0] == 0x635de30
cleanup = {18:lazy,41:0x64df4a0,60:0x64df4a0,68:0x63f0a50}
fields = [cleanup,{7:0x6496738},{6:0x6496918},{8:node.dest(0x4775b18)},cleanup,{}]
construct = {8:table,66:0x64df480,136:0x64df490,158:lazy,166:0x63f0a50,172:0x64df4c0}


def compare(src, a, b, fixups):
    raw, target = src.body(a), node.body(b)
    placed = bytearray(raw)
    assert len(raw) == len(target)
    assert set(fixups) == {x-a for x in src.fields if a <= x < a+len(raw)}
    for offset,dest in fixups.items():
        kind,name = src.fields[a+offset]
        print('field',offset,kind,name,hex(src.dest(a+offset)),hex(dest))
        placed[offset:offset+4] = pack('<i',dest-b-offset-4)
    print('body',hex(a),hex(b),hex(node.fde[b]),len(raw),raw.hex(),target.hex())
    assert placed == target
    for k in range(len(raw)):
        placed[k] ^= 1
        assert placed != target
        placed[k] ^= 1
    return sum(x==y for x,y in zip(raw,target)),len(raw)


def probe(d):
    root = work/d
    for a,b in [('prefix.rs','src/main.rs'),('Cargo.toml.in','Cargo.toml'),('Cargo.lock.in','Cargo.lock')]:
        assert (here/a).read_bytes() == (root/b).read_bytes()
    src = Image(root/'target/release/rpc-err')
    syms = src.section('.symtab')
    src.fields = {}
    for r in src.section('.rela.text').iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        src.fields[r['r_offset']] = r['r_info_type'],sym.name
    def one(key):
        a, = [s['st_value'] for s in syms.iter_symbols() if key in s.name]
        return a
    orig = one('9construct17h')
    t = src.dest(orig+8)
    print(d,hex(t),hex(table))
    starts = [src.rel[t+8*i][0] for i in range(6)]
    for i,role in enumerate(roles):
        assert starts[i] == one('5error'+str(len(role))+role+'17h')
    assert src.read(t,48,'.data.rel.ro') == node.read(table,48,'.data.rel.ro') == bytes(48)
    records = []
    for i,b in enumerate(addresses):
        off = table+8*i
        _,va,data = node.rel[off]
        assert data == pack('<QQq',off,8,b)
        print(roles[i],hex(va),data.hex())
        records.append(data)
    assert pack('<QQq',table,8,addresses[4]) != records[0]
    for i in (0,4):
        assert src.dest(starts[i]+18) == src.dest(orig+158)
        for k in [41,60]:
            assert src.fields[starts[i]+k] == (9,'_rjem_sdallocx')
    sid = src.read(src.dest(starts[3]+8),16,'.rodata')
    tid = node.read(fields[3][8],16,'.rodata')
    print('TypeId mismatch',sid.hex(),tid.hex())
    assert sid != tid
    counts = [compare(src,orig,0x4775d40,construct)]
    counts += [compare(src,*args) for args in zip(starts,addresses,fields)]
    print('raw,placed',list(map(sum,zip(*counts))))
    return src,starts


first, starts = probe('errprobe')
second, other = probe('second')
assert starts == other
assert all(first.body(a) == second.body(a) for a in starts)
