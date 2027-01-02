"""Offline RE-001 #3906. Run from the checkout root with Python 3."""
import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

BASE = '00efe93c37332eb1bddaae5e4ee298a6e3a2415a'
NODE = Path('artifacts/node/115/hl-node')
SRC = Path('src/hyper-fork/src')
REMOTE = 0x2e7d9e0
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# ELF VA, exclusive end, .eh_frame record, catalogue body digest.
ROWS = [
    (0x2e7c100, 0x2e7d609, 0x11b6900, 'a4cd1e7d91b91aeaa985b141e528a3c4c446e24e92814c46cc5b3cfd76ab600b'),
    (REMOTE, 0x2e7db4f, 0x11b6954, '5b1ed79d024fb162922729ab5f46b2cb22448137cb4e45c8fe388dd27f64c5b4'),
    (0x15aeae0, 0x15af9cc, 0x1057060, 'b369010a321398f63f5088f200c4a0e7c262a1ac436dbb7a6dd8555f3e11c972'),
    (0x2e7db50, 0x2e7e7ed, 0x11b6988, 'e85497701e2a8bd400c01a6f92a02aec8269f6f0a984327a9042c59a48e50937'),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def read(va, n):
    image.seek(next(elf.address_offsets(va, n)))
    data = image.read(n)
    if not (len(data) == n):
        raise AssertionError()
    return data


def native():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {}
    for start, end, fde, digest in ROWS:
        delta, size = struct.unpack('<iI', read(fde + 8, 8))
        if not ((fde + 8 + delta, size) == (start, end - start)):
            raise AssertionError()
        data = read(start, size)
        if not (sha(data) == digest):
            raise AssertionError()
        ins = list(md.disasm(data, start))
        if not (ins[-1].address + ins[-1].size == end):
            raise AssertionError()
        code.update((i.address, i) for i in ins)
        print('FDE', hex(fde), hex(start), hex(end), digest)

    calls = [a for a, i in code.items() if i.mnemonic == 'call' and i.op_str == hex(REMOTE)]
    if not (calls == [0x2e7cf35, 0x2e7d0a5, 0x2e7d1d4, 0x2e7d252]):
        raise AssertionError()
    # Check branch destinations and retain the actual surrounding argument moves.
    for a, dest in [(0x2e7cf04, 0x2e7cf50), (0x2e7da0c, 0x2e7daed),
                    (0x15aeb3e, 0x15aec3e), (0x15aecd6, 0x15aecf4),
                    (0x15aed0e, 0x15aed6f), (0x15aee55, 0x15aef11)]:
        if not (code[a].mnemonic.startswith('j') and code[a].op_str == hex(dest) and dest in code):
            raise AssertionError()
    ranges = [
        (0x2e7c13c, 0x2e7c145), (0x2e7cef6, calls[0]), (0x2e7d078, calls[1]),
        (0x2e7d19e, calls[2]), (0x2e7d22f, calls[3]), (REMOTE+11, 0x2e7da0c),
        (0x2e7dab4, 0x2e7dac8), (0x2e7daed, 0x2e7db00),
        (0x15aeafe, 0x15aeb3e), (0x15aec3e, 0x15aec51), (0x15aecb4, 0x15aecd6),
        (0x15aecf4, 0x15aed0e), (0x15aedbc, 0x15aedda), (0x2e7db61, 0x2e7db6c),
        (0x2e7e536, 0x2e7e545), (0x15aede0, 0x15aedf4), (0x15aedfa, 0x15aee3e),
        (0x15aee40, 0x15aee55), (0x15aef11, 0x15aef11), (0x15aef61, 0x15aef69),
        (0x15aef79, 0x15aef7e),
    ]
    for lo, hi in ranges:
        while lo <= hi:
            i = code[lo]
            print(f'{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
            lo += i.size

    for table, dest in [(0x468720, 0x15aeb15), (0x468730, 0x15aee40)]:
        if not (table + struct.unpack('<i', read(table, 4))[0] == dest):
            raise AssertionError()
        print('state 0', hex(table), '->', hex(dest))
    entry, = (t for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
              if a == 0x64df508)
    if not (entry & 0xffffffff == 6):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(entry >> 32).name == 'memcpy'):
        raise AssertionError()
    print('GLOB_DAT 0x64df508 memcpy')
    slots = {0x64e14a8: 0x2e7db50, 0x64df770: 0x1680bd0, 0x645a230: 0x448bd0}
    rel = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
           if t == 8 and a in slots}
    if not (rel == slots):
        raise AssertionError()
    for a, v in slots.items():
        print('RELATIVE', hex(a), hex(v))
    for a, va in [(0x15aeb05, 0x468720), (0x15aee30, 0x468730), (0x15aedfa, 0x64df508),
                  (0x15aedda, 0x64e14a8), (0x2e7db00, 0x64df770),
                  (0x2e7daed, 0x620b69), (0x2e7daf4, 0x645a230)]:
        i = code[a]
        if not (a + i.size + struct.unpack('<i', i.bytes[-4:])[0] == va):
            raise AssertionError()
    size, line, col = struct.unpack('<QII', read(0x645a238, 16))
    path = read(slots[0x645a230], size)
    if not (path.endswith(b'hyper-fork/src/client/connect/http.rs') and (line, col) == (546, 55)):
        raise AssertionError()
    msg = read(0x620b69, 53)
    if not (msg == b'divide by zero error when dividing duration by scalar'):
        raise AssertionError()
    print(path.decode(), line, col, msg.decode())
    return read(REMOTE, 367)


def compare(obj, target):
    if not (obj[:242] == target[:242] and obj[241] == 0xc3):
        raise AssertionError()


def regression(directory):
    # Compile the same public-API test with the original standalone unit.
    path = SRC / 'client/connect/http.rs'
    old = run('git', 'show', f'{BASE}:{path}')
    new = path.read_text()
    name = 'configured_zero_timeout_on_empty_remote_panics_even_with_override'
    begin = new.rindex('    #[test]', 0, new.index('fn ' + name))
    end = new.index('    #[test]', new.index('fn ' + name))
    unit = directory / 'base.rs'
    unit.write_text(old.rstrip().removesuffix('}') + new[begin:end] + '}')
    exe = directory / 'base'
    run('rustc', '+1.95.0', '--edition=2024', '--test', '-O', unit, '-o', exe)
    failure = subprocess.run([exe, name], capture_output=True, text=True)
    if not (failure.returncode == 101 and 'did not panic as expected' in failure.stdout):
        raise AssertionError()
    print('base', BASE, name, 'did not panic as expected (exit 101)')


def rebuilt(directory, target):
    regression(directory)
    cmd = ['rustc', '+1.95.0', '--test', '--edition=2024', '--crate-name', 'hyper_fork',
           '-Copt-level=3', '-Ccodegen-units=1', '-Coverflow-checks=yes', '--emit=obj,link']
    print(*cmd, '--out-dir <scratch>', SRC / 'lib.rs')
    run(*cmd, '--out-dir', directory, SRC / 'lib.rs')
    tests = run(directory / 'hyper_fork', '--test-threads=1')
    if not ('10 passed; 0 failed' in tests):
        raise AssertionError()
    print(tests.split('; finished in')[0].strip())
    with (directory / 'hyper_fork.o').open('rb') as stream:
        obj = ELFFile(stream)
        symbols = obj.get_section_by_name('.symtab')
        sym, = (s for s in symbols.iter_symbols() if 'with_timeout' in s.name and s['st_info']['type'] == 'STT_FUNC')
        idx = sym['st_shndx']
        body = obj.get_section(idx).data()
        if not (sym['st_value'] == 0 and sym['st_size'] == len(body) == len(target)):
            raise AssertionError()
        print('object', sha(body), body.hex())
        if not (sha(body) == '64b60ab1e7954cbbb5252407808f29f67d2d94d5bb4aa58230021119633efd9b'):
            raise AssertionError()
        rela, = (s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA' and s['sh_info'] == idx)
        for r in rela.iter_relocations():
            ref = symbols.get_symbol(r['r_info_sym'])
            name = ref.name or obj.get_section(ref['st_shndx']).name
            if 'expect_failed' in name or 'rust_dealloc' in name:
                name = 'expect_failed' if 'expect_failed' in name else '__rust_dealloc'
            name = re.sub(r'\.Lanon\..*', '.Lanon', name)
            print('RELA', hex(r['r_offset']), describe_reloc_type(r['r_info_type'], obj), name, r['r_addend'])
            if not (r['r_offset'] >= 242):
                raise AssertionError()
            if r['r_offset'] == 0x11c:
                if not (obj.get_section(ref['st_shndx']).data() == read(0x620b69, 53)):
                    raise AssertionError()
    compare(body, target)
    diff = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
    print('raw equal', len(target)-len(diff), '/', len(target), 'no masks. differing offsets', *diff)
    print('target tail +242', target[242:].hex())
    corrupt = bytearray(body)
    if not (corrupt[0x29] == 5):
        raise AssertionError()
    corrupt[0x29] = 4
    try:
        compare(corrupt, target)
    except AssertionError:
        print('rejected corrupt stride shift 5 -> 4, unmodified prefix 242/242')
    else:
        raise AssertionError('corrupt divisor accepted')


if not __debug__:
    raise RuntimeError('assertions required')
if not (sha(NODE.read_bytes()) == DIGEST):
    raise AssertionError()
print('RE-001 #3906', DIGEST, run('rustc', '+1.95.0', '-V').strip(), capstone.__version__, elftools.__version__)
with NODE.open('rb') as image, tempfile.TemporaryDirectory(dir='work') as scratch:
    elf = ELFFile(image)
    rebuilt(Path(scratch), native())
