"""Static RE-006 ring lookup and prechecked take paths."""
import re
import subprocess as sp
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone

src = Path(__file__).resolve().with_name('search.rs')
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
digest = sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, 'search.rs', sha256(src.read_bytes()).hexdigest(), capstone.__version__)


def run(*args):
    return sp.check_output(args, text=True)


print(run('rustc', '-Vv'), run('objdump', '--version').splitlines()[0])
section = next(x for x in run('readelf', '-WS', node).splitlines() if ' .text ' in x)
assert '0000000001419300 1418300' in section
print(section)
frames = dict(re.findall(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', run('readelf', '-wf', node)))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def body(base, size):
    assert int(frames[f'{base:016x}'], 16) == base + size
    raw = data[base-4096:base-4096+size]
    print('FDE', hex(base), hex(base+size), sha256(raw).hexdigest())
    return raw


def build():
    with TemporaryDirectory() as d:
        archive = Path(d) / 'libsearch.rlib'
        run('rustc', '-O', '-Ccodegen-units=16', '--crate-type=rlib', src, '-o', archive)
        sp.run(['ar', 'x', archive], cwd=d, check=True)
        (obj, section), = [(o, r.split()[1]) for o in sorted(Path(d).glob('*.o'))
                           for r in run('objdump', '-h', o).splitlines()
                           if 'binary_search_by' in r and 'VecDeque' in r]
        assert 'R_X86_64' not in run('objdump', '-r', '-j', section, obj)
        out = Path(d) / 'body'
        run('objcopy', '-j', section, '-O', 'binary', obj, out)
        return section, out.read_bytes()


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


search = 0x57f36b0
symbol, raw = build()
assert (symbol, raw) == build()
print(symbol, raw.hex())
assert raw == body(search, 283)
for i in md.disasm(raw, search):
    show(i)
assert i.address + i.size == search + len(raw)
for j in range(len(raw)):
    bad = bytearray(raw)
    bad[j] ^= 1
    assert bad != data[search-4096:search-4096+283]
print('283/283 bytes equal twice, 283 corruptions rejected')


def inspect(base, raw, checks, verbose):
    rows = {i.address-base: i for i in md.disasm(raw, base)}
    assert sum(i.size for i in rows.values()) == len(raw)
    for offset, expected in checks.items():
        i = rows[offset]
        if verbose:
            show(i)
        assert i.mnemonic + ' ' + i.op_str == expected


def verify(base, length, checks):
    raw = body(base, length)
    inspect(base, raw, checks, True)
    for offset in checks:
        bad = bytearray(raw)
        bad[offset] = 0x90
        try:
            inspect(base, bad, checks, False)
        except (AssertionError, KeyError):
            continue
        raise AssertionError(offset)
    print('rejected instruction replacements', len(checks))


for take, remove, cleanup in [(0x5a10250, 0x4ddfa30, 0x4dddf70),
                              (0x5a10560, 0x4dde450, 0x4ddfdc0)]:
    verify(remove, 0x38b, {
        0x1c: f'jno {remove+0x35:#x}',
        0x3b: f'call {search:#x}',
        0x40: 'cmp rax, 1',
        0x44: f'jne {remove+0x4f:#x}',
        0x46: 'mov byte ptr [rbx + 0x22], 2',
        0x4a: f'jmp {remove+0x357:#x}',
        0xf3: 'cmp r8, r9',
        0xf6: f'jae {remove+0x110:#x}',
        0x12d: 'call 0x580c850',
        0x132: 'dec r15',
        0x135: 'mov qword ptr [r14 + 0x18], r15',
    })
    verify(take, 0x30b, {
        0x1a2: 'lea rdi, [rsp + 0x28]',
        0x1af: f'call {remove:#x}',
        0x1b4: 'cmp byte ptr [rsp + 0x4a], 2',
        0x1b9: f'jne {take+0x1cd:#x}',
        0x1bb: 'mov word ptr [rbx + 0x10], 0xd4',
        0x1c1: 'mov qword ptr [rbx], 1',
        0x1c8: f'jmp {take+0x296:#x}',
        0x22b: 'cmp qword ptr [r12 + 0x18], 0',
        0x231: f'je {take+0x2ab:#x}',
        0x2b8: f'call {cleanup:#x}',
    })
