"""Run from the checkout root with assertions enabled. Only the probe is run."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEBUG = 0x5c45d20
WORKER = 0x5c43040


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.loads = [s for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.rel = {}
        raw = self.elf.get_section_by_name('.rela.dyn').data()
        for addr, kind, value in struct.iter_unpack('<QQq', raw):
            if kind == 8:
                self.rel[addr] = value

    def read(self, va, n):
        for s in self.loads:
            delta = va - s['p_vaddr']
            if 0 <= delta <= s['p_filesz'] - n:
                off = delta + s['p_offset']
                return self.data[off:off+n]
        raise ValueError(hex(va))

    def rip(self, field):
        return field + 4 + struct.unpack('<i', self.read(field, 4))[0]

    def fmt(self, start):
        ref, adapter, template, got = [self.rip(start+i) for i in (7, 19, 38, 49)]
        assert self.read(ref+8, 8) == struct.pack('<Q', 21)
        message = self.read(self.rel[ref], 21)
        pattern = self.read(template, 18)
        assert message == b'insufficient capacity' and pattern == b'\x0fCapacityError: \xc0\0'
        print('fmt', hex(start), 'str/ptr/adapter/template/got/write',
              *map(hex, (ref, self.rel[ref], adapter, template, got, self.rel[got])),
              message, pattern)
        return adapter, self.rel[got]


def fde(start, size, record):
    length, cie, offset, span = struct.unpack('<IIiI', node.read(record, 16))
    assert length >= 12 and record+4-cie == 0xca6ed8
    assert (record+8+offset, span) == (start, size)
    body = node.read(start, size)
    ins = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(body, start))
    assert ins[-1].address + ins[-1].size == start + size
    print('FDE', hex(record), hex(start), size, sha(body))
    return {i.address: i for i in ins}


def dispatch(table):
    assert node.read(table, 24) == struct.pack('<QQQ', 0, 4, 4)
    if node.rel[table+24] != DEBUG:
        raise ValueError("wrong Debug method")


def boundary():
    w = fde(WORKER, 1541, 0xfdde30)
    edges = [(a, i.mnemonic, i.op_str) for a, i in w.items()
             if i.mnemonic.startswith('j') and i.op_str in
             ('0x5c435af', '0x5c435b8', '0x5c435c4', '0x5c435e4')]
    print('branches', [(hex(a), m, d) for a, m, d in edges])
    assert edges == [(0x5c430e4, 'je', '0x5c435af'), (0x5c431d3, 'je', '0x5c435b8'),
                     *[(a, 'ja', '0x5c435e4') for a in
                       (0x5c433ff, 0x5c43454, 0x5c43479, 0x5c43552)],
                     (0x5c435b6, 'jmp', '0x5c435c4')]
    for a, m, _ in edges:
        if m == 'ja':
            assert w[a-4].mnemonic == 'cmp' and w[a-4].op_str == 'r11d, 0x20'
    for a, line, col, suffix in [(0x5c435af, 27, 15, b'rust_decimal/src/str.rs'),
                                  (0x5c435b8, 30, 15, b'rust_decimal/src/str.rs'),
                                  (0x5c435e4, 234, 33, b'arrayvec/src/array_string.rs')]:
        assert w[a].mnemonic == 'lea'
        loc = node.rip(a+3)
        size, row, column = struct.unpack('<QII', node.read(loc+8, 16))
        path = node.read(node.rel[loc], size)
        assert path == b'/home/ubuntu/hl/code_Mainnet/z_vendor/' + suffix
        assert (line, col) == (row, column)
        print(hex(a), hex(loc), hex(node.rel[loc]), path, row, column)
    assert node.read(node.rip(0x5c435ce), 43) == b'called `Result::unwrap()` on an `Err` value'
    assert w[0x5c435d2].op_str.startswith('rcx, [rip')
    table = node.rip(0x5c435d5)
    dispatch(table)
    for a, dest in [(0x5c435de, 0x1680c30), (0x5c435eb, 0x1681e40)]:
        assert w[a].mnemonic == 'call' and node.rel[node.rip(a+2)] == dest
        print('call', hex(a), hex(dest))
    h = fde(0x1680c30, 82, 0xcc3024)
    assert h[0x1680c40].op_str == 'qword ptr [rbp - 0x20], rdx'
    assert h[0x1680c44].op_str == 'qword ptr [rbp - 0x18], rcx'
    assert h[0x1680c5b].op_str == 'rax, [rbp - 0x20]'
    assert node.rip(0x1680c66) == 0x1687260
    thunk = fde(0x1687260, 16, 0xcc3700)
    ops = [i.mnemonic+' '+i.op_str for i in thunk.values()]
    assert ops == ['mov rax, qword ptr [rdi]', 'mov rcx, qword ptr [rdi + 8]',
                   'mov rcx, qword ptr [rcx + 0x18]', 'mov rdi, rax', 'jmp rcx']
    print('table', hex(table), 'slot', hex(table+24), hex(DEBUG), ops)
    original = node.rel[table+24]
    try:
        node.rel[table+24] = original+1
        dispatch(table)
    except ValueError as e:
        print('corrupt RELATIVE +1 rejected:', e)
    else:
        raise AssertionError('accepted corrupted vtable')
    finally:
        node.rel[table+24] = original


def compare(body, label):
    differences = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
    assert len(body) == len(target) and set(differences) <= mask
    print(label, sha(body), 'raw', 58-len(differences), '/58 diff', differences,
          'outside fields 42/42')


def moves(code, initial):
    regs = initial.copy()
    ins = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(code, 0))
    assert ins[-1].mnemonic == 'jmp' and ins[-1].address+6 == len(code)
    assert ins[-1].op_str.startswith('qword ptr [rip')
    for i in ins[:-1]:
        assert i.mnemonic == 'mov'
        dst, src = i.op_str.split(', ')
        if src in ('qword ptr [rdi]', 'qword ptr [rdi + 8]'):
            assert regs['rdi'] == 'ref'
            regs[dst] = 'ptr' if '+' not in src else 'len'
        else:
            regs[dst] = regs[src]
    return {k: regs[k] for k in ('rdi', 'rsi', 'rdx')}


def core(linked, suffix, va, size):
    sym, = [s for s in linked.elf.get_section_by_name('.symtab').iter_symbols()
            if s.name.endswith(suffix) and s['st_size'] == size]
    start = sym['st_value']
    src, dst = linked.read(start, size), node.read(va, size)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    fields = set()
    for i in md.disasm(src, start):
        if any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands):
            # Both 66-prefixed movdqa loads end in disp32 even when
            # Capstone 5.0.7 reports disp_size 2. Check the encoded value.
            assert i.size-i.disp_offset == 4
            assert struct.unpack('<i', i.bytes[-4:])[0] == i.disp
            pos = i.address-start+i.disp_offset
            fields.update(range(pos, pos+4))
            print('RIP', hex(pos), hex(linked.rip(start+pos)), hex(node.rip(va+pos)))
    assert i.address+i.size == start+size
    diff = {i for i in range(size) if src[i] != dst[i]}
    print(sym.name, hex(start), hex(va), sha(src), 'raw', size-len(diff), size,
          'outside RIP', size-len(fields), 'remaining diff', sorted(diff-fields)[:16])
    assert diff <= fields
    return start


def build(src, tmp):
    print(src.name, json.loads((src/'.cargo_vcs_info.json').read_text(encoding="utf-8"))['git']['sha1'],
          'errors.rs', sha((src/'src/errors.rs').read_bytes()))
    rust = ['rustc', '+1.95.0', '--edition=2018', '-O', '-C', 'overflow-checks=yes']
    lib = tmp/'libarrayvec.rlib'
    subprocess.run(rust+['--crate-name', 'arrayvec', '--crate-type=rlib',
                         src/'src/lib.rs', '-o', lib], check=True)
    subprocess.run(rust+['--extern', f'arrayvec={lib}', '--emit=obj,link',
                         HERE/'probe.rs', '--out-dir', tmp], check=True)
    result = subprocess.check_output([tmp/'probe']).strip()
    assert result == b'32 32 CapacityError: insufficient capacity 7'
    print('native', result)
    obj = ELFFile(io.BytesIO((tmp/'probe.o').read_bytes()))
    sym, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
            if 'arrayvec..errors..CapacityError' in s.name and 'Debug' in s.name
            and s['st_info']['type'] == 'STT_FUNC']
    section = obj.get_section(sym['st_shndx'])
    reloc = obj.get_section_by_name('.rela'+section.name)
    fields = [(r['r_offset'], r['r_info_type'], r['r_addend']) for r in reloc.iter_relocations()]
    assert fields == [(7,2,-4), (19,2,-4), (38,2,-4), (49,9,-4)]
    print(sym.name, fields)
    compare(section.data(), 'object')
    linked = Image((tmp/'probe').read_bytes())
    symbols = linked.elf.get_section_by_name('.symtab')
    fn, = symbols.get_symbol_by_name(sym.name)
    assert fn['st_size'] == 58
    start = fn['st_value']
    compare(linked.read(start, 58), 'linked')
    adapter, write = linked.fmt(start)
    for va in (adapter, write):
        print(hex(va), [s.name for s in symbols.iter_symbols() if s['st_value'] == va])
    assert write == core(linked, '4core3fmt5write', 0x1680500, 448)
    pad = core(linked, '9Formatter3pad', 0x167fa70, 1065)
    tail = linked.rel[linked.rip(adapter+15)]
    print('source adapter tail', hex(tail), linked.read(tail, 18).hex())
    other = linked.read(adapter, 19)
    assert linked.rel[linked.rip(tail+14)] == pad
    assert node.rel[node.rip(0x5c46180+15)] == 0x167fa70
    initial = {'rdi': 'ref', 'rsi': 'formatter'}
    args = moves(linked.read(tail, 18), moves(other, initial))
    assert args == moves(helper, initial)
    print('both pad entries', args)
    print('adapter source/target', other.hex(), helper.hex(),
          'non-displacement differences', [i for i in range(15) if other[i] != helper[i]])


data = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(data) == DIGEST
print(DIGEST, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
print(subprocess.check_output(['rustc', '+1.95.0', '-V']).decode().strip())
node = Image(data)
boundary()
fde(DEBUG, 58, 0xfde3fc)
target = node.read(DEBUG, 58)
adapter, write = node.fmt(DEBUG)
assert (adapter, write) == (0x5c46180, 0x1680500)
fde(0x1680500, 448, 0xcc2f48)
fde(0x167fa70, 1065, 0xcc2ec0)
fde(adapter, 19, 0xfde414)
helper = node.read(adapter, 19)
print('adapter tail', hex(node.rel[node.rip(adapter+15)]))
mask = {a+i for a in (7, 19, 38, 49) for i in range(4)}
prior = HERE.parent/'RE-002-node115-integrated-node-windows'
record, = [x for x in json.loads((prior/'records.json').read_text(encoding="utf-8"))['records'] if x['start'] == DEBUG]
off = record['source_offset']
body = (prior/'bodies.bin').read_bytes()[off:off+58]
assert sha(body) == record['source_body_sha256'] and sha(target) == record['target_body_sha256']
compare(body, 'prior thin-16')
with tempfile.TemporaryDirectory(dir='work') as directory:
    tmp = Path(directory)
    build(Path('src/hl-node/vendor/arrayvec-0.7.9'), tmp)
    cache = Path.home()/'.cargo/registry/cache'
    archive = next(cache.glob('*/arrayvec-0.7.6.crate'))
    assert sha(archive.read_bytes()) == '7c02d123df017efcdfbd739ef81735b36c5ba83ec3c59c80a9d7ecc718f92e50'
    with tarfile.open(archive) as tar:
        tar.extractall(tmp, filter='data')
    build(tmp/'arrayvec-0.7.6', tmp)
