"""Static #115 loader attribution. Run from the checkout root."""
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

def sha(data):
    return hashlib.sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(node.read_bytes()) == digest
print("node115", digest)

vendor = Path("src/node115-db/vendor")
lib = "libloading-0.8.9/"
clang = "clang-sys-1.9.1/"
rocks = "librocksdb-sys-0.11.0+8.1.1/rocksdb/"


def source(path, *markers):
    data = (vendor / path).read_bytes()
    lines = data.decode().splitlines()
    indices = [next(i for i, line in enumerate(lines, 1) if s in line) for s in markers]
    print(path, sha(data), *indices)


source(lib+"Cargo.toml", 'version = "0.8.9"', 'license = "ISC"')
source(clang+"Cargo.toml", 'runtime = ["libloading"]', '[dependencies.libloading]')
source(clang+"src/link.rs", 'libloading::Library::new(&path)', 'library.library.get(')
source(lib+"src/safe.rs", 'imp::Library::new(filename)', 'self.0.get(symbol)')
source(lib+"src/os/unix/consts.rs", 'RTLD_LAZY: c_int = 1;', 'RTLD_LOCAL: c_int = 0;',
       'RTLD_NOW: c_int = 2;')
source(lib+"src/os/unix/mod.rs", 'Library::open(Some(filename), RTLD_LAZY | RTLD_LOCAL)',
       'let symbol = dlsym(self.handle', 'Err(None) => on_null()', 'target_os = "linux"',
       'self.get_singlethreaded(symbol)', 'pointer: ptr::null_mut()')
source(rocks+"env/env_posix.cc", 'dlclose(handle_)', '*func = dlsym(handle_', 'Status::NotFound("Error finding symbol:',
       'dlopen(NULL, RTLD_NOW)', 'dlopen(library_name.c_str(), RTLD_NOW)', 'dlopen(full_name.c_str(), RTLD_NOW)')
source(rocks+"include/rocksdb/status.h", 'kNotFound = 1', 'return Status(kNotFound, msg, msg2)')

stream = node.open("rb")
elf = ELFFile(stream)
assert elf['e_machine'] == 'EM_X86_64'
sections = [elf.get_section_by_name(n) for n in ('.text', '.plt', '.rodata', '.eh_frame', '.data.rel.ro')]


def read(a, n):
    s = next(s for s in sections if s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size'])
    stream.seek(s['sh_offset'] + a - s['sh_addr'])
    return stream.read(n)


def literal(a, expected):
    assert read(a, len(expected)+1) == expected.encode()+b'\0'
    print(hex(a), repr(expected))


md = Cs(CS_ARCH_X86, CS_MODE_64)


def check(a, expected, data=None):
    addr, size, op, args = next(md.disasm_lite(read(a, 15) if data is None else data, a, 1))
    actual = op + ' ' + args
    assert actual == expected, (hex(a), actual, expected)
    print(hex(addr), actual)
    return size


def lea(a, dest, target):
    off = struct.unpack('<i', read(a+3, 4))[0]
    assert a+7+off == target
    check(a, f'lea {dest}, [rip {"+" if off >= 0 else "-"} {abs(off):#x}]')


# zPLR CIE with pcrel sdata4 FDE initial_location.
cie = 0x13d7108
assert read(cie+4, 15) == bytes(4)+b'\x01zPLR\0\x01\x78\x10\x07\x9b'
assert read(cie+23, 2) == b'\x1b\x1b'
for f, start, end in [(0x13f6bdc, 0x5fe2040, 0x5fe2202), (0x13f6e64, 0x5fe30e0, 0x5fe464f)]:
    back, disp, size = struct.unpack('<IiI', read(f+4, 12))
    assert f+4-back == cie and f+8+disp == start and start+size == end
    print("FDE", hex(f), hex(start), hex(end), size, sha(read(start, size)))

rel = {}
imports = {}
symbols = elf.get_section_by_name('.dynsym')
for section in ('.rela.dyn', '.rela.plt'):
    for a, info, value in struct.iter_unpack('<QQq', elf.get_section_by_name(section).data()):
        kind = info & 0xffffffff
        if kind == 8:
            rel[a] = value
        elif kind in (6, 7):
            name = symbols.get_symbol(info >> 32).name
            if name == '_Znwm':
                assert kind == 7 and value == 0
                new_slot = a
            if name in ('dlopen', 'dlsym', 'dlerror', 'dlclose'):
                imports[a] = name, kind

assert read(0x63f0dd0, 2) == b'\xff\x25'
assert 0x63f0dd6 + struct.unpack('<i', read(0x63f0dd2, 4))[0] == new_slot
print('PLT', hex(0x63f0dd0), hex(new_slot), '_Znwm')
plt = {0x63f14c0: 'dlopen', 0x63f0c90: 'dlsym', 0x63f1480: 'dlerror', 0x63f1470: 'dlclose'}
got = 0x64ec840
assert len(imports) == 5 and imports[got] == ('dlsym', 6)
for stub, name in plt.items():
    assert read(stub, 2) == b'\xff\x25'
    slot = stub+6+struct.unpack('<i', read(stub+2, 4))[0]
    assert imports[slot] == (name, 7)
    print("PLT", hex(stub), hex(slot), name)

# Exhaustive byte candidate scan for these encodings only.
sites = {
    0x5fe1f36: 0x63f1470, 0x5fe1f86: 0x63f1470, 0x5fe1fdc: 0x63f1470,
    0x5fe206c: 0x63f1480, 0x5fe2079: 0x63f0c90, 0x5fe20c0: 0x63f1480,
    0x5fe3131: 0x63f14c0, 0x5fe363d: 0x63f1480, 0x5fe3845: 0x63f14c0,
    0x5fe3bd1: 0x63f14c0, 0x6369d92: 0x63f0c90, 0x6369df2: 0x63f0c90,
    0x5c87ca4: got,
}
code = sections[0].data()
base = sections[0]['sh_addr']
for prefix in (b'\xe8', b'\xe9', b'\xff\x15', b'\xff\x25'):
    targets = plt if len(prefix) == 1 else imports
    i = code.find(prefix)
    while 0 <= i <= len(code)-len(prefix)-4:
        j = i+len(prefix)
        dest = base+j+4+struct.unpack_from('<i', code, j)[0]
        if dest in targets:
            assert sites.pop(base+i) == dest
            assert prefix in (b'\xe8', b'\xff\x15')
            operand = hex(dest) if len(prefix) == 1 else f'qword ptr [rip + {dest-base-j-4:#x}]'
            check(base+i, 'call '+operand)
        i = code.find(prefix, i+1)
assert not sites
for a, p, symbol in [(0x5c87c9b, 0x444428, '__pthread_get_minstack'),
                     (0x6369d84, 0x440c01, 'pthread_create'), (0x6369de4, 0x440c01, 'pthread_create')]:
    lea(a, 'rsi', p)
    literal(p, symbol)
    check(a+7, 'xor edi, edi' if p == 0x444428 else 'mov rdi, 0xffffffffffffffff')


def relative(slot, target):
    assert rel[slot] == target
    print("RELATIVE", hex(slot), hex(target))


for table, ti, string, name in [
        (0x64cea10, 0x64ce888, 0x972c40, '*N7rocksdb12_GLOBAL__N_18PosixEnvE'),
        (0x64ce900, 0x64ce858, 0x972bc0, '*N7rocksdb12_GLOBAL__N_119PosixDynamicLibraryE'),
        (0x64cecc8, 0x64ce8a0, 0x972c80, '*St15_Sp_counted_ptrIPN7rocksdb12_GLOBAL__N_119PosixDynamicLibraryELN9__gnu_cxx12_Lock_policyE2EE')]:
    assert read(table-16, 8) == bytes(8)
    relative(table-8, ti)
    relative(ti+8, string)
    literal(string, name)
relative(0x64ce868, 0x64ce838)
relative(0x64ce840, 0x972b70)
literal(0x972b70, 'N7rocksdb14DynamicLibraryE')
relative(0x64cea10+45*8, 0x5fe30e0)
for i, entry in enumerate((0x5fe1f20, 0x5fe1f70, 0x5fe0fd0, 0x5fe2040)):
    relative(0x64ce900+8*i, entry)
relative(0x64cecd8, 0x5fe1fc0)

check(0x5fe30f8, 'mov rbp, qword ptr [rdx + 8]')
check(0x5fe3101, 'mov qword ptr [rsp + 0x20], r8')
check(0x5fe3119, 'test rbp, rbp')
check(0x5fe311c, 'jne 0x5fe3788')
check(0x5fe3127, 'xor edi, edi')
check(0x5fe3830, 'mov rdi, qword ptr [rsp + 0xb0]')
check(0x5fe3bc4, 'mov rdi, qword ptr [rsp + 0xf0]')
for flags, call, branch, alloc, vptr, install, save, reg, control in [
        (0x5fe3122, 0x5fe3131, 'je 0x5fe363d', 0x5fe3142, 0x5fe3156, 0x5fe3161, 0x5fe319e, 'rbp', 0x5fe31a7),
        (0x5fe3838, 0x5fe3845, 'je 0x5fe361a', 0x5fe3856, 0x5fe386b, 0x5fe387e, 0x5fe38bb, 'rbp', 0x5fe38c4),
        (0x5fe3bcc, 0x5fe3bd1, 'jne 0x5fe40b1', 0x5fe40b1, 0x5fe40ce, 0x5fe40d9, 0x5fe4119, 'r12', 0x5fe4137)]:
    check(flags, 'mov esi, 2')
    check(call, 'call 0x63f14c0')
    check(call+5, f'mov {reg}, rax')
    check(call+8, 'test rax, rax')
    check(call+11, branch)
    check(alloc, 'mov edi, 0x30')
    check(alloc+5, 'call 0x63f0dd0')
    lea(vptr, 'rax', 0x64ce900)
    check(install, 'mov qword ptr [rbx], rax')
    check(save, f'mov qword ptr [rbx + 0x28], {reg}')
    lea(control, 'rcx', 0x64cecc8)
check(0x5fe31ae, 'mov qword ptr [rax + 0x10], rbx')
check(0x5fe31b9, 'mov qword ptr [rax], rcx')
check(0x5fe31bc, 'mov rcx, qword ptr [rsp + 0x20]')
check(0x5fe31c5, 'mov qword ptr [rcx], rbx')
check(0x5fe31cc, 'mov qword ptr [rcx + 8], rax')
for a in (0x5fe1f20, 0x5fe1f70):
    lea(a+4, 'rax', 0x64ce900)
    check(a+18, 'mov rdi, qword ptr [rdi + 0x28]')
    check(a+22, 'call 0x63f1470')
check(0x5fe1fc5, 'mov rbx, qword ptr [rdi + 0x10]')
lea(0x5fe1fce, 'rax', 0x64ce900)
check(0x5fe1fd5, 'mov rdi, qword ptr [rbx + 0x28]')
check(0x5fe1fdc, 'call 0x63f1470')
check(0x5fe0fd4, 'mov rax, qword ptr [rdi + 8]')

handle = 'mov rdi, qword ptr [r13 + 0x28]'
for a, expected in [
        (0x5fe2048, 'mov r13, rsi'), (0x5fe204d, 'mov r12, rcx'),
        (0x5fe2051, 'mov rbp, rdx'), (0x5fe2055, 'mov rbx, rdi'),
        (0x5fe206c, 'call 0x63f1480'), (0x5fe2071, 'mov rsi, qword ptr [rbp]'),
        (0x5fe2075, handle), (0x5fe2079, 'call 0x63f0c90'),
        (0x5fe207e, 'mov qword ptr [r12], rax'), (0x5fe2082, 'test rax, rax'),
        (0x5fe2085, 'je 0x5fe20c0'), (0x5fe2089, 'mov dword ptr [rbx], 0'),
        (0x5fe20b3, 'mov rax, rbx'), (0x5fe20c0, 'call 0x63f1480'),
        (0x5fe20c5, 'mov rdi, rax'), (0x5fe20cf, 'test rdi, rdi'),
        (0x5fe20d2, 'je 0x5fe20d9'), (0x5fe2129, 'mov edx, 0x16'),
        (0x5fe2171, 'mov esi, 1'), (0x5fe2176, 'mov rdi, rbx'),
        (0x5fe2187, 'call 0x61cf670'), (0x61cf695, 'mov byte ptr [rdi], sil')]:
    check(a, expected)
lea(0x5fe212e, 'rsi', 0x44b355)
literal(0x44b355, 'Error finding symbol: ')

# Exercise the same semantic checks without relying on the whole-file digest.
changed = bytearray(read(0x5fe2075, 4))
assert changed[-1] == 0x28
changed[-1] = 0x20
try:
    check(0x5fe2075, handle, bytes(changed))
except AssertionError as error:
    print('REJECT handle', *error.args[0])
else:
    raise AssertionError('accepted wrong handle')
rel[0x64ce918] = rel[0x64ce910]
try:
    relative(0x64ce918, 0x5fe2040)
except AssertionError:
    print('REJECT lookup slot 0x64ce918 redirected to Name', hex(rel[0x64ce918]))
else:
    raise AssertionError('accepted wrong slot')
stream.close()
print('PASS 3 dlopen, 4 dlsym, 3 dlerror, 3 dlclose, 2 negative controls')
