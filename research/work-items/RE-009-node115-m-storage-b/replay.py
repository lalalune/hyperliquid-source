"""Run from the repository root. Never load either ELF as executable code."""
import hashlib, io, json, re, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
import capstone as cs

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
V = Path('src/node115-db/vendor/rocksdb-0.21.0/src')
PREFIX = '/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(b):
    return hashlib.sha256(b).hexdigest()

def build(t):
    # Preserve the crate's source coordinates by blanking unrelated items.
    def extract(name, sites):
        src = (V/name).read_text(encoding="utf-8").splitlines()
        out = []
        for line, count, header in sites:
            out.extend([''] * (line-2-len(out)))
            out.append('#[no_mangle] pub '+header+' {')
            assert len(out) == line-1
            out.extend(src[line-1:line-1+count])
            out.append('}')
        (t/name).write_text('\n'.join(out), encoding="utf-8")
    extract('db_iterator.rs', [(109,1,'fn iterator(inner:*mut u8)')])
    extract('db.rs', [(629,2,'fn names(cf:CF)->Vec<std::ffi::CString>')])
    extract('db_options.rs', [
        (56,1,'fn cache(capacity:usize)'),
        (650,4,'fn block(block_opts:*mut u8)'),
        (3065,1,'fn options(opts:*mut u8)'),
        (3195,4,'fn write(write_opts:*mut u8)')])
    def prepend(name, line):
        f = t/name
        f.write_text(line+f.read_text(encoding="utf-8"), encoding="utf-8")
    prepend('db.rs','use std::ffi::CString; pub struct CF {name:String}')
    f = t/'db.rs'
    f.write_text(f.read_text(encoding="utf-8").replace('Vec<std::ffi::CString> {',
                 'Vec<std::ffi::CString> { std::iter::once(cf)').replace('.collect();','.collect()'), encoding="utf-8")
    prepend('db_options.rs','use std::ptr::NonNull; mod ffi { extern "C" { pub fn rocksdb_cache_create_lru(n:usize)->*mut u8; }}')
    (t/'probe.rs').write_bytes((P/'probe.rs').read_bytes())
    subprocess.run(['rustc','+1.95.0','--edition=2018','--crate-type=cdylib',
                    '-O','-Ccodegen-units=1','--emit=obj,link',
                    '--remap-path-prefix',f'{t.resolve()}={PREFIX}',
                    str(t.resolve()/'probe.rs'),'--out-dir',str(t)],check=True)

# One independently selected instruction per physical copy, including repeats.
SITES = {'names':[0x37bf1e2], 'iterator':[0x26984de,0x370477e,0x51eb700],
         'block':[0x4524937], 'options':[0x452496a], 'write':[0x2a0e7a3],
         'cache':[0x45249e0]}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True

class Image:
    def __init__(self, path):
        data = path.read_bytes()
        if path.name == 'hl-node':
            assert digest(data) == SHA
        self.elf = ELFFile(io.BytesIO(data))
        assert self.elf['e_machine'] == 'EM_X86_64'
        self.sections = {}
        for name in ['.text','.rodata','.data.rel.ro']:
            s = self.elf.get_section_by_name(name)
            self.sections[name] = s['sh_addr'],s.data()
        self.rels = {}
        for x,k,z in struct.iter_unpack('<QQq',self.elf.get_section_by_name('.rela.dyn').data()):
            assert x not in self.rels
            self.rels[x] = (k,z)

    def take(self, x, n, sec='.rodata'):
        base,b = self.sections[sec]
        assert base <= x <= base+len(b)-n
        return b[x-base:x-base+n]

    def record(self, x):
        raw = self.take(x,24,'.data.rel.ro')
        assert [i for i in range(-7,24) if x+i in self.rels] == [0]
        kind,z = self.rels[x]
        assert kind == 8 and raw[:8] == bytes(8)
        n,line,col = struct.unpack('<QII',raw[8:])
        return raw,z,self.take(z,n+1)

    def instructions(self, lo, hi):
        return list(MD.disasm(self.take(lo,hi-lo,'.text'),lo))

def dest(i):
    if i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP:
        return i.address+i.size+i.disp

def message(img, code, pos):
    before,at,after = code[pos-1:pos+2]
    assert before.op_str.startswith('rdi,') and at.op_str.startswith('rdx,')
    assert after.mnemonic == 'mov' and after.op_str.startswith('esi,')
    addr = dest(before)
    return addr,img.take(addr,after.operands[1].imm)

def inputs(obj):
    e = ELFFile(obj.open('rb'))
    result = set()
    for sec in e.iter_sections():
        if sec.name.startswith('.data.rel.ro.') and sec.data_size == 24:
            rs = e.get_section_by_name('.rela'+sec.name)
            rel, = rs.iter_relocations()
            assert rel['r_offset']==0 and rel['r_info_type']==1
            sym = e.get_section(rs['sh_link']).get_symbol(rel['r_info_sym'])
            offset = sym['st_value']+rel['r_addend']
            names = e.get_section(sym['st_shndx'])
            assert names.name == '.rodata.str1.1'
            path = names.data()[offset:].split(b'\0',1)[0]+b'\0'
            result.add((sec.data(),path))
    assert len(result)==6
    return result

def compare(t):
    build(t)
    objects = inputs(t/'probe.o')
    probe = Image(t/'libprobe.so')
    node = Image(Path('artifacts/node/115/hl-node'))
    bounds = [tuple(int(v,16) for v in row.split()[:2]) for row in
              Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    rows,records,blob,log = [],[],bytearray(),[SHA]
    def add(x,b,label,ptr=None):
        if any(w['address']==x for w in rows):
            return
        section = '.rodata' if ptr is None else '.data.rel.ro'
        assert node.take(x,len(b),section) == b
        for shift in [-1,1]:
            assert node.take(x+shift,len(b),section) != b
        h = digest(b)
        ref = None
        if ptr is not None:
            ref = dict(path=str(P/'records.json'),pointer=['records',len(records),'relocations'])
            records.append(dict(address=x,relocations=[dict(offset=0,width=8,kind=8,addend=ptr)]))
        rows.append(dict(id=f'node115-storage-rocks-site-{x:x}',target='node115',
            component='storage',dependency='vendored-crates',label=label,section=section,
            address=x,size=len(b),target_body_sha256=h,
            source=dict(path=str(P/'probe.bin'),encoding='binary',offset=len(blob),
                        length=len(b),body_sha256=h),
            source_kind='rustc 1.95.0 linked rocksdb 0.21.0 expression probe with remapped paths',
            boundary_basis=('Complete 24-byte input section with one filename relocation'
                if ptr else 'Rust string length from Location plus trailing NUL' if b.endswith(b'\0')
                else 'Assertion pointer and immediate slice length in both ELFs'),
            evidence=str(P/'records.json'),relocations=ref))
        blob.extend(b)
        log.append(f'{x:x} {section} {len(b)} equal {h}')
    for name,sites in SITES.items():
        sym, = probe.elf.get_section_by_name('.dynsym').get_symbol_by_name(name)
        lo = sym['st_value']
        code = probe.instructions(lo,lo+sym['st_size'])
        j, = [j for j,i in enumerate(code) if dest(i) in probe.rels and
              probe.rels[dest(i)][1] in range(*ro_range(probe)) and
              probe.take(probe.rels[dest(i)][1],len(PREFIX)) == PREFIX.encode()]
        loc = dest(code[j])
        raw,pz,path = probe.record(loc)
        objects.remove((raw,path))
        for site in sites:
            lo,hi = [b for b in bounds if b[0]<=site<b[1]][0]
            ins = node.instructions(lo,hi)
            k, = [k for k,i in enumerate(ins) if i.address==site]
            x = dest(ins[k])
            body,z,target_path = node.record(x)
            assert body==raw and target_path==path
            log.append(f'{name} linked {code[j].address:x}->{loc:x}->{pz:x} '
                       f'node FDE [{lo:x},{hi:x}) {site:x} {ins[k].bytes.hex()}->{x:x}->{z:x} '
                       f'raw {body.hex()}')
            add(x,raw,f'rocksdb::{name} Location {struct.unpack("<II",raw[16:])} at {x:x}',z)
            add(z,path,'rocksdb source path '+path[:-1].decode().split('/')[-1])
            if name in ('block','options','write'):
                _,msg = message(probe,code,j)
                addr,expected = message(node,ins,k)
                assert msg==expected,(msg,expected)
                add(addr,msg,msg.decode())
    assert not objects and len(records)==8 and len(rows)==14
    if '--unregistered' in sys.argv:
        files = [Path('research/data-windows.json'),*Path('research/data-windows').glob('*.json')]
        for f in files:
            for w in json.loads(f.read_text(encoding="utf-8")).get('data_windows',[]):
                for r in rows:
                    assert (r['address']+r['size'] <= w['address'] or
                            w['address']+w['size'] <= r['address']),w['id']
        print('no registry overlap')
    def matches(x,expected,delta=0,flip=False):
        try:
            b,z,path = node.record(x)
            if flip:
                b = b[:16]+bytes([b[16]^1])+b[17:]
            return b == expected[0] and node.take(z+delta,len(path)) == expected[1]
        except AssertionError:
            return False
    for rec in records:
        x = rec['address']
        b,z,path = node.record(x)
        for off in (-24,24):
            assert not matches(x+off,(b,path))
        for off in (-1,1):
            assert not matches(x,(b,path),off)
        other = next(r['relocations'][0]['addend'] for r in records if r['relocations'][0]['addend']!=z)
        assert not matches(x,(b,path),other-z)
        assert not matches(x,(b,path),flip=True)
        log.append(f'{x:x} rejected neighbors +/-24, pointer +/-1, substitute {other:x}, line bit 0')
    log.append(f'{len(rows)} windows {len(blob)} bytes, all +/-1 byte shifts rejected')
    def dump(d):
        return (json.dumps(d,indent=2)+'\n').encode()
    return {'probe.bin':bytes(blob),'offline.log':('\n'.join(log)+'\n').encode(),
            'records.json':dump(dict(target_sha256=SHA,records=records)),
            'candidates.json':dump(dict(schema_version=1,windows=[],data_windows=rows))}

def ro_range(img):
    a,b = img.sections['.rodata']
    return a,a+len(b)

if __name__=='__main__':
    import sys
    if not __debug__:
        raise RuntimeError('assertions required')
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for name,b in compare(Path(tmp)).items():
            if sys.argv[1:]==['--generate']:
                (P/name).write_bytes(b)
            else:
                assert (P/name).read_bytes()==b,name
            print(name,len(b),digest(b))
