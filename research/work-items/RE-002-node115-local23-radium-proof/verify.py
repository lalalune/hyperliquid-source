"""RE-002 #3929. Run at repository root. No target code runs."""
import json
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")

PACKET = Path(__file__).resolve().parent
NODE = Path('artifacts/node/115/hl-node')
START = 0x5bdf610
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def digest(data):
    return sha256(data).hexdigest()


def decode(data, addr):
    ins = list(MD.disasm(data, addr))
    assert sum(i.size for i in ins) == len(data)
    return ins


def signature(ins):
    # Keep every memory AND/OR, including width, LOCK and indexed scale.
    result = []
    for i in ins:
        op = i.mnemonic.split()[-1]
        if op in ('and', 'or') and i.operands[0].type == X86_OP_MEM:
            dst = i.operands[0]
            assert dst.mem.base and dst.mem.disp == 0
            scale = dst.mem.scale if dst.mem.index else 0
            key = (op, dst.size, 0xf0 in i.prefix, scale)
            result.append((key, i))
    return sorted(result, key=lambda pair: pair[0])


def pattern(rows):
    return [key for key, _ in rows]


def raw(rows):
    return ' '.join(f'{i.address:#x}={i.bytes.hex()}' for _, i in rows)


def target(elf):
    code = elf.get_section_by_name('.text')
    def read(addr, n):
        off = addr - code['sh_addr']
        assert 0 <= off <= code['sh_size'] - n
        elf.stream.seek(code['sh_offset'] + off)
        return elf.stream.read(n)

    body = read(START, 711)
    windows = json.loads(Path('research/byte-windows/dep-vendored-crates-01.json').read_text())
    w, = [w for w in windows['windows']
          if w['id'] == 'node115-w3-thinlto-vendored-crates-5bdf610']
    assert (w['start'], w['end']) == (START, START + len(body))
    assert digest(body) == w['target_body_sha256']
    src = w['source']
    with open(src['path'], 'rb') as f:
        f.seek(src['offset'])
        obj = f.read(src['length'])
    assert len(obj) == len(body) and digest(obj) == src['body_sha256']
    diff = [i for i, (a, b) in enumerate(zip(body, obj)) if a != b]
    fields = [0x7f,0x96,0xa1,0xa8,0xb5,0xbc,0x259,0x2a5,0x2b1,0x2b8]
    assert diff == [x+k for x in fields for k in range(4)][:-1]
    print('consumer', digest(body), 'prior-object', digest(obj))
    print('changed-bytes', len(diff), 'field-starts', *(hex(x) for x in fields))

    frame = elf.get_section_by_name('.eh_frame')
    elf.stream.seek(frame['sh_offset'] + 0xfd9b2c - frame['sh_addr'])
    _, cie, delta, size = unpack_from('<IIiI', elf.stream.read(16))
    assert 0xfd9b30 - cie == 0xca6ed8
    assert (0xfd9b34 + delta, size) == (START, len(body))
    caller = decode(read(0x2668a75, 20), 0x2668a75)
    assert [i.op_str for i in caller[:2]] == ['rsi, [r15 + 0x3f0]', 'rdi, [r15 + 0x2b8]']
    ins = decode(body, START)
    at = {i.address:i for i in ins}
    def slot(i):
        assert i.mnemonic == 'call' and i.op_str.startswith('qword ptr [rip')
        return i.address + i.size + i.disp
    entry, zero = slot(caller[2]), slot(at[0x5bdf728])
    assert (entry, zero) == (0x64e5ff0, 0x64df750)
    rela = elf.get_section_by_name('.rela.dyn')
    refs = {a:(t,b) for a,t,b in iter_unpack('<QQq', rela.data()) if a in (entry, zero)}
    assert refs[entry] == (8, START)
    info, addend = refs[zero]
    assert (info & 0xffffffff, addend) == (6, 0)
    assert elf.get_section(rela['sh_link']).get_symbol(info >> 32).name == 'memset'
    print('2668a83 -> RELATIVE 64e5ff0 -> 5bdf610 FDE fd9b2c size', size,
          '5bdf728 -> GLOB_DAT 64df750 memset')
    for a,b in [(0x5bdf6eb,0x5bdf737),(0x5bdf816,0x5bdf846)]:
        print(hex(a), body[a-START:b-START].hex())
    rows = signature(ins)
    assert pattern(rows) == [('and',8,False,0)]*2 + [('or',8,False,8)]
    assert [i.address for _,i in rows] == [0x5bdf71a,0x5bdf842,0x5bdf829]
    assert pattern(signature(decode(obj, START))) == pattern(rows)
    print('target', raw(rows))
    # Corrupt only the SIB scale, bypassing both digest checks.
    damaged = bytearray(body)
    damaged[0x5bdf82c-START] ^= 0x40
    bad = signature(decode(bytes(damaged), START))
    assert pattern(bad) == pattern(rows)[:2] + [('or',8,False,4)]
    print('corrupt', raw(bad), 'rejected')
    return pattern(rows)


V = Path('src/node115-db/vendor')


def build(out, packet, atomic):
    def compile_crate(name, version, edition, deps=(), cfg=()):
        src = V / f'{name}-{version}/src/lib.rs' if version else packet / 'probe.rs'
        args = ['rustc', '+1.95.0', '--target', 'x86_64-unknown-linux-gnu',
                '--crate-name', name, '--edition', str(edition), '--crate-type=lib',
                '-O', '-C', 'overflow-checks=yes', '--cap-lints=allow',
                '--out-dir', str(out), '-L', str(out), str(src)]
        for dep in deps:
            args.extend(['--extern', f'{dep}={out}/lib{dep}.rlib'])
        for flag in cfg:
            args.extend(['--cfg', flag])
        if not version:
            args.append('--emit=obj')
        subprocess.run(args, check=True)
    compile_crate('tap', '1.0.1', 2015)
    compile_crate('wyz', '0.5.1', 2018, ['tap'])
    compile_crate('funty', '2.0.0', 2018)
    compile_crate('radium', '0.7.0', 2018, cfg=['radium_atomic_'+w for w in ('8','16','32','64','ptr')])
    compile_crate('bitvec', '1.1.1', 2021, ['tap','wyz','funty','radium'],
                  (['feature="atomic"'] if atomic else []) + ['feature="std"', 'feature="alloc"'])
    compile_crate('probe', None, 2021, ['bitvec'])


def compare(out, atomic, expected):
    build(out, PACKET, atomic)
    with (out/'probe.o').open('rb') as f:
        elf = ELFFile(f)
        symbols = elf.get_section_by_name('.symtab')
        bodies = {}
        for name in ('plain', 'cell', 'alias', 'atomic', 'narrow'):
            sym, = symbols.get_symbol_by_name(name)
            section = elf.get_section(sym['st_shndx'])
            start = sym['st_value']
            data = section.data()[start:start+sym['st_size']]
            bodies[name] = data
            rows = signature(decode(data, 0))
            locked = name == 'atomic' or (name == 'alias' and atomic)
            width = 4 if name == 'narrow' else 8
            assert pattern(rows) == [('and',width,locked,0)]*2 + [('or',width,locked,width)]
            match = pattern(rows) == expected
            assert match == (not locked and width == 8)
            print('feature', int(atomic), name, len(data), raw(rows),
                  'compatible' if match else 'distinct')
        assert bodies['plain'] == bodies['cell']
        assert bodies['alias'] == bodies['atomic' if atomic else 'plain']


node_hash = digest(NODE.read_bytes())
assert node_hash == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', node_hash)
with NODE.open('rb') as stream:
    expected = target(ELFFile(stream))
for path in ('radium-0.7.0/Cargo.toml','radium-0.7.0/src/lib.rs','radium-0.7.0/src/types.rs',
             'bitvec-1.1.1/Cargo.toml','bitvec-1.1.1/src/access.rs','bitvec-1.1.1/src/store.rs'):
    print(path, digest((V/path).read_bytes()))
for feature in (True, False):
    with tempfile.TemporaryDirectory(dir='work') as directory:
        compare(Path(directory), feature, expected)
print('PASS')
