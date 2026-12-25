"""RE-002 #3929. Static ELF proof, run from repository root."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
import tomllib

from elftools.elf.elffile import ELFFile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def compact(path):
    return ''.join(path.read_text(encoding='utf-8').split())


def cargo(folder):
    return tomllib.loads((folder / 'Cargo.toml').read_text(encoding='utf-8'))


root = Path('src/node115-db')
vendor = root / 'vendor'
pp = vendor / 'prettyplease-0.2.37'
bg = vendor / 'bindgen-0.65.1'
sys = vendor / 'librocksdb-sys-0.11.0+8.1.1'
rocks = sys / 'rocksdb'
check(cargo(pp)['package']['version'] == '0.2.37' and
      'pubfnunparse(file:&File)->String{letmutp=Printer::new();p.file(file);p.eof()}' in
      compact(pp / 'src/lib.rs'), 'printer')
check(cargo(bg)['dependencies']['prettyplease'] == {'version': '0.2.0'} and
      'prettyplease' not in cargo(bg)['features'], 'formatter dependency')
lib = compact(bg / 'lib.rs')
check('#[cfg(feature="prettyplease")]Formatter::Prettyplease=>{returnOk(prettyplease::unparse(&syn::parse_quote!(#tokens)));}' in lib
      and 'implDefaultforFormatter{fndefault()->Self{Self::Rustfmt}}' in lib, 'formatter')
build = compact(sys / 'build.rs')
dep = cargo(sys)['build-dependencies']['bindgen']
check(dep['features'] == ['runtime'] and not dep['default-features'] and
      'ifenv::var("TARGET").as_deref()==Ok("x86_64-unknown-linux-gnu")&&env::var_os("ROCKSDB_INCLUDE_DIR").is_none()' in build
      and 'fs::copy("bindings-x86_64-unknown-linux-gnu.rs",out_path.join("bindings.rs"),)' in build
      and 'return;}letbindings=bindgen::Builder::default()' in build, 'binding selection')
lock = tomllib.loads((root / 'Cargo.lock').read_text())
check(not {'prettyplease', 'bindgen', 'librocksdb-sys'} & {p['name'] for p in lock['package']}, 'db lock')
bindings = compact(sys / 'bindings-x86_64-unknown-linux-gnu.rs')
cpp = compact(rocks / 'db/c.cc')
arena = compact(rocks / 'db/arena_wrapped_db_iter.h')
iterator = compact(rocks / 'include/rocksdb/iterator.h')

target = Path('artifacts/node/115/hl-node')
digest = sha256(target.read_bytes()).hexdigest()
check(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'node')
print('RE-002 #3929 node115', digest)
print('prettyplease 0.2.37 | bindgen cfg-gated formatter, default Rustfmt | GNU default headers copied | absent from node115-db lock')
with target.open('rb') as f:
    elf = ELFFile(f)
    sections = {}
    for name in ('.text', '.eh_frame', '.rodata'):
        sec = elf.get_section_by_name(name)
        sections[name] = (sec['sh_addr'], sec.data())
    rel = {p: a for p, info, a in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
           if info == 8}


def read(va, size, name='.text'):
    base, data = sections[name]
    off = va - base
    check(0 <= off <= len(data) - size, name)
    return data[off:off+size]


def frame(addr, start):
    raw = read(addr, 16, '.eh_frame')
    length, back, delta, size = unpack_from('<IIiI', raw)
    cie = read(addr + 4 - back, 28, '.eh_frame')
    check(cie[4:8] == bytes(4) and
          (cie[8:17] == b'\x01zR\0\x01\x78\x10\x01\x1b' or
           (cie[8:19] == b'\x01zPLR\0\x01\x78\x10\x07\x9b' and cie[23:25] == b'\x1b\x1b')),
          'CIE encoding')
    check(length >= 12 and addr + 8 + delta == start and size > 0, 'FDE start')
    read(start, size)
    return size


def branch(pc, data):
    return pc + len(data) + unpack_from('<i', data, len(data)-4)[0]


def bridge(pc, raw, dest):
    check(raw[:4] == bytes.fromhex('f30f1efa') and len(raw) == 13, 'entry')
    check(raw[4:8] == bytes.fromhex('488b7f28'), 'inner field')
    check(raw[8] == 0xe9 and branch(pc, raw) == dest, 'same-slot tail')


outer, inner = 0x64ca558, 0x64cc0a0
for table, name in [(outer, b'N7rocksdb18ArenaWrappedDBIterE'), (inner, b'N7rocksdb6DBIterE')]:
    ti = rel[table - 8]
    base = rel[ti + 16]
    check(read(rel[ti+8], len(name)+1, '.rodata') == name + b'\0' and
          read(rel[base+8], 19, '.rodata') == b'N7rocksdb8IteratorE', 'RTTI')
    print(f'{table:#x} RTTI={ti:#x} name={rel[ti+8]:#x} {name.decode()} base={base:#x}')

# A separate construction path writes the field read by every forwarding thunk.
check('db_iter_=new(mem)DBIter(' in compact(rocks / 'db/arena_wrapped_db_iter.cc'), 'placement')
for fde, entry, stop in [(0x13df624, 0x5dcd5b0, 0x5dcd752),
                         (0x13df580, 0x5dcd270, 0x5dcd572),
                         (0x13e7f8c, 0x5e9de30, 0x5e9e2c4),
                         (0x116989c, 0x2a0da50, 0x2a0db3e),
                         (0x1100bb8, 0x2398df0, 0x239903f)]:
    check(entry + frame(fde, entry) == stop, 'construction/caller bounds')
    print(f'FDE {fde:x} [{entry:x},{stop:x})')


def evidence(pc, expected):
    data = read(pc, len(expected)//2)
    check(data.hex() == expected, f'construction {pc:x}')
    print(f'{pc:x} {data.hex()}')
    return data


for pc, opcode, table in [(0x5dcd612, '488d05', outer), (0x5e9de90, '488d15', inner)]:
    lea = read(pc, 7)
    check(lea[:3].hex() == opcode and branch(pc, lea) + 16 == table, 'vptr')
    print(f'{pc:x} {lea.hex()} +16 -> {table:x}')
evidence(0x5dcd622, '48c74328000000004883c010488903')
evidence(0x5dcd661, '4889df')
evidence(0x5dcd28e, '4889fb')
evidence(0x5dcd30a, '4889c7')
evidence(0x5dcd349, '4889442450')
evidence(0x5dcd353, '488b442450660fefc048894328')
evidence(0x5e9de4a, '4889fb')
evidence(0x5e9dea3, '4883c21048897330488913')
for pc, dest in [(0x5dcd6b9, 0x5dcd270), (0x5dcd34e, 0x5e9de30)]:
    ins = read(pc, 5)
    check(ins[0] == 0xe8 and branch(pc, ins) == dest, 'constructor call')
    print(f'{pc:x} {ins.hex()} -> {dest:x}')

# C suffix, C++ method, caller, wrapper FDE, forwarding FDE, DBIter FDE
rows = [
    ('seek_to_first', 'SeekToFirst', 0x2a0dabb, 0xfed888, 0xff50a0, 0x13e8390),
    ('seek_to_last', 'SeekToLast', 0x2a0daae, 0xfed89c, 0xff508c, 0x13e85e8),
    ('seek', 'Seek', 0x2a0dae5, 0xfed8b0, 0xff5078, 0x13e8330),
    ('seek_for_prev', 'SeekForPrev', 0x2a0dad8, 0xfed8cc, 0xff5064, 0x13e8588),
    ('next', 'Next', 0x2398f6b, 0xfed8e8, 0xff5050, 0x13e82b8),
    ('prev', 'Prev', 0x2398ef4, 0xfed8fc, 0xff503c, 0x13e8510),
]
last = 0
for index, (suffix, method, pc, wf, af, df) in enumerate(rows, 3):
    key = index in (5, 6)
    fn = 'rocksdb_iter_' + suffix
    args = ',k:*constlibc::c_char,klen:usize' if key else ''
    sig = 'pubfn' + fn + '(arg1:*mutrocksdb_iterator_t' + args
    check(sig + ');' in bindings or sig + ',);' in bindings, fn)
    extra = ',constchar*k,size_tklen' if key else ''
    call = 'Slice(k,klen)' if key else ''
    check(f'void{fn}(rocksdb_iterator_t*iter{extra}){{iter->rep->{method}({call});}}' in cpp, 'C adapter')
    param = 'constSlice&target' if key else ''
    pos = iterator.index(f'virtualvoid{method}({param})=0;')
    check(pos > last and f'void{method}({param})override{{db_iter_->{method}({"target" if key else ""});}}' in arena, 'forwarder')
    last = pos
    site = read(pc, 6)
    check(site[:2] == b'\xff\x15' and read(pc-3, 3) == bytes.fromhex('4c89ff'), 'handle call')
    got = branch(pc, site)
    wrapper = rel[got]
    size = frame(wf, wrapper)
    prefix = ('f30f1efa4883ec28488b3f64488b042528000000488944241831c0488b07488934244889e64889542408ff50'
              if key else 'f30f1efa488b3f488b07ff60')
    code = read(wrapper, len(prefix)//2+1)
    slot = code[-1]
    check(size >= len(code) and code[:-1] == bytes.fromhex(prefix) and slot == index*8, 'virtual dispatch')
    thunk, dest = rel[outer+slot], rel[inner+slot]
    raw = read(thunk, frame(af, thunk))
    bridge(thunk, raw, dest)
    end = dest + frame(df, dest)
    print(f'{fn} {pc:x}:{site.hex()} -> {got:x} -> {wrapper:x}:{code.hex()}')
    print(f'  +{slot:#x} {outer+slot:x} -> {thunk:x}:{raw.hex()} -> {dest:x} == RELATIVE[{inner+slot:x}] end={end:x} FDE={wf:x}/{af:x}/{df:x}')
    if method == 'Seek':
        for offset, why in [(7, 'inner field'), (9, 'same-slot tail')]:
            bad = bytearray(raw)
            bad[offset] ^= 1
            try:
                bridge(thunk, bad, dest)
            except ValueError as error:
                check(str(error) == why, 'control reason')
                print(f'  REJECT {thunk+offset:x} xor 01: {why}')
            else:
                raise ValueError('missed corruption')
print('PASS 6 caller/adapter/forwarder chains, 23 FDEs, 2 controls')
