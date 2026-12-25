"""Offline #115 checkpoint error ABI. Run from the repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
from elftools.elf.elffile import ELFFile

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(ok, label):
    if not ok:
        raise ValueError(label)


db = Path('src/node115-db')
app = db / 'rocksdb-checkpoint'
vendor = db / 'vendor'
lazy = vendor / 'lazy_static-1.5.1'
bind = vendor / 'bindgen-0.65.1'
sys = vendor / 'librocksdb-sys-0.11.0+8.1.1'
rust = vendor / 'rocksdb-0.21.0/src'
sources = sha256()


def source(path, *parts):
    data = path.read_bytes()
    sources.update(sha256(data).digest())
    s = ' '.join(data.decode().split())
    for part in parts:
        check(part in s, str(path) + ' ' + part)
    return s


source(app / 'Cargo.toml', '[patch.crates-io]', 'lazy_static = { path = "../vendor/lazy_static-1.5.1" }')
lock = source(app / 'Cargo.lock', 'name = "lazy_static" version = "1.5.1"')
for parent, child in [('rocksdb', 'librocksdb-sys'), ('librocksdb-sys', 'bindgen'), ('bindgen', 'lazy_static')]:
    row, = [r for r in lock.split('[[package]]') if r.startswith(f' name = "{parent}" ')]
    check(f'"{child}"' in row.split('dependencies = [')[1], parent)
source(lazy / 'Cargo.toml', 'name = "lazy_static" version = "1.5.1"')
source(lazy / 'src/lib.rs', 'not(feature = "spin_no_std"), path = "inline_lazy.rs"',
       '__lazy_static_create!(LAZY, $T); LAZY.get(__static_ref_initialize)')
source(lazy / 'src/inline_lazy.rs', 'Cell<MaybeUninit<T>>, Once', 'self.1.call_once(||', 'MaybeUninit::new(f())')
source(bind / 'Cargo.toml', '[dependencies.lazy_static] version = "1"')
source(bind / 'lib.rs', 'extern crate lazy_static;', 'if clang_sys::is_loaded() { return; }',
       'clang_sys::load().expect(', 'clang_sys::get_library().expect(', 'Result<Bindings, BindgenError> { ensure_libclang_is_loaded();',
       'lazy_static! { static ref LIBCLANG: std::sync::Arc<clang_sys::SharedLibrary>',
       'clang_sys::set_library(Some(LIBCLANG.clone()))')
source(vendor / 'clang-sys-1.9.1/src/link.rs',
       'thread_local!(static LIBRARY: RefCell<Option<Arc<SharedLibrary>>>',
       'LIBRARY.with(|l| l.borrow_mut().clone())',
       'LIBRARY.with(|l| mem::replace(&mut *l.borrow_mut(), library))')
source(sys / 'Cargo.toml', '[build-dependencies.bindgen] version = "0.65" features = ["runtime"]')
source(sys / 'build.rs', 'Ok("x86_64-unknown-linux-gnu") && env::var_os("ROCKSDB_INCLUDE_DIR").is_none()',
       'fs::copy( "bindings-x86_64-unknown-linux-gnu.rs"', 'return; } let bindings = bindgen::Builder::default()')
source(sys / 'bindings-x86_64-unknown-linux-gnu.rs', 'rust-bindgen 0.65.1',
       'pub fn rocksdb_checkpoint_create( checkpoint: *mut rocksdb_checkpoint_t, checkpoint_dir: *const libc::c_char, log_size_for_flush: u64, errptr: *mut *mut libc::c_char, );')
source(sys / 'rocksdb/db/c.cc', 'SaveError(errptr, checkpoint->rep->CreateCheckpoint(',
       '*errptr = strdup(s.ToString().c_str());', 'free(*errptr);')
source(app / 'lib.rs', 'checkpoint.create_checkpoint(path)')
source(rust / 'checkpoint.rs', 'LOG_SIZE_FOR_FLUSH: u64 = 0_u64', 'ffi_try!(ffi::rocksdb_checkpoint_create(')
source(rust / 'ffi_util.rs', '::std::ptr::null_mut(); let result = $($function)::*($($arg,)* &mut err);',
       'String::from_utf8_lossy(cstr.to_bytes()).into_owned()', 'let s = from_cstr(ptr); libc::free(ptr as *mut c_void);')
check(sources.hexdigest() == 'c13c9e9cbcd89e1529b23a946e4774ebf43a62eb077bf4a4a17d03f5ae691d50', 'source digest')
print('checkpoint -> rocksdb -> librocksdb-sys -> build bindgen -> lazy_static 1.5.1')
print('source SHA256 of ordered binary digests', sources.hexdigest())

node = Path('artifacts/node/115/hl-node').read_bytes()
check(sha256(node).hexdigest() == TARGET, 'node')
print('node115', TARGET)
elf = ELFFile(BytesIO(node))
check(elf['e_machine'] == 'EM_X86_64' and elf.little_endian, 'architecture')
sections = [elf.get_section_by_name(n) for n in ('.text', '.plt', '.eh_frame')]


def read(a, n):
    for s in sections:
        i = a - s['sh_addr']
        if 0 <= i <= s['sh_size'] - n:
            p = s['sh_offset'] + i
            return node[p:p+n]
    raise ValueError(hex(a))


for fde, start, length, digest in [
    (0x1069f58, 0x1696e00, 608, '1936b76b45dacb42d1c78057c564ab26d21fa0c2be29b31b2c619469fa8c3a30'),
    (0x13d7428, 0x5d342b0, 184, '56d8706ef64a7b4081548b8da9c31ced890f0d6fd2a837d70d017b10741baa07'),
    (0xfec670, 0x5d2e0e0, 112, 'ccb4618414ca0f72f3142f87abc6f1546e7969a948fa97fdb80c1e28ea61202b'),
]:
    delta, rel, size = unpack_from('<IiI', read(fde+4, 12))
    cie = read(fde+4-delta, 25)
    check((cie[8:12] == b'\x01zR\0' and cie[16] == 27) or
          (cie[8:14] == b'\x01zPLR\0' and cie[24] == 27), 'CIE pcrel sdata4')
    check((fde+8+rel, size) == (start, length), 'FDE')
    check(sha256(read(start, size)).hexdigest() == digest, 'raw body')
    print(f'FDE {fde:#x} [{start:#x},{start+size:#x}) sha256 {digest}')

dyn = elf.get_section_by_name('.dynsym')
rels = {}
for name in ('.rela.dyn', '.rela.plt'):
    for addr, info, add in iter_unpack('<QQq', elf.get_section_by_name(name).data()):
        rels[addr] = (info & 0xffffffff, info >> 32, add)


def edge(a, kind, expected, code=None):
    raw = read(a, 6) if code is None else code
    check(raw[:2] == (b'\xff\x25' if kind == 7 else b'\xff\x15'), 'RIP instruction')
    slot = a + 6 + unpack_from('<i', raw, 2)[0]
    k, sym, add = rels[slot]
    dest = hex(add) if sym == 0 else dyn.get_symbol(sym).name
    check((k, dest) == (kind, expected) and (not sym or add == 0), 'wrong destination')
    print(f'{a:#x} {raw.hex()} slot={slot:#x} type={k} sym={sym} {dest}')
    return sym


def direct(a, dest):
    raw = read(a, 5)
    check(raw[0] == 232 and a+5+unpack_from('<i', raw, 1)[0] == dest, 'direct')
    print(f'{a:#x} {raw.hex()} -> {dest:#x}')


# Contiguous instruction evidence, including both sides of the FFI.
for a, end in [(0x1696efa, 0x1696f21), (0x5d342bc, 0x5d342cb), (0x5d342db, 0x5d34315),
               (0x5d2e0e0, 0x5d2e0f1), (0x5d2e101, 0x5d2e12d), (0x1696f21, 0x1696f59),
               (0x1696f77, 0x1696fd8)]:
    print(f'{a:#x} {read(a, end-a).hex()}')
edge(0x1696f11, 8, '0x5d342b0')
direct(0x5d34310, 0x5d2e0e0)
direct(0x5d2e106, 0x63f0b50)
free = edge(0x63f0b50, 7, 'free')
direct(0x5d2e11d, 0x63f0da0)
edge(0x63f0da0, 7, 'strdup')
edge(0x1696f24, 6, 'strlen')
edge(0x1696f35, 8, '0x141ca00')
edge(0x1696fae, 6, 'memcpy')
check(edge(0x1696fc7, 6, 'free') == free, 'free symbol identity')


def branch(a, opcode, dest, code=None):
    raw = read(a, 2) if code is None else code
    check(raw[0] == opcode and a+2+unpack_from('b', raw, 1)[0] == dest, 'wrong branch')
    print(f'{a:#x} {raw.hex()} -> {dest:#x}')


branch(0x5d34308, 0x74, 0x5d34315)
branch(0x5d2e104, 0x74, 0x5d2e10b)
branch(0x1696f1f, 0x74, 0x1696f77)
branch(0x1696f52, 0x75, 0x1696f89)
branch(0x1696f57, 0x79, 0x1696f90)
branch(0x1696f90, 0x74, 0x1696fb9)
branch(0x1696f8e, 0xeb, 0x1696fc4)
branch(0x1696fb7, 0xeb, 0x1696fc4)

# Mutate local instruction copies after authentication to exercise the decoders.
site = 0x1696fc7
redirect = read(site, 2) + pack('<i', 0x64df698-site-6)
for label, test in [
    ('wrong destination', lambda: edge(site, 6, 'free', redirect)),
    ('wrong branch', lambda: branch(0x1696f1f, 0x74, 0x1696f77, b'\x75' + read(0x1696f20, 1))),
]:
    try:
        test()
    except ValueError as exc:
        check(str(exc) == label, 'unexpected rejection')
        print('rejected', label)
    else:
        raise ValueError('accepted corruption')
