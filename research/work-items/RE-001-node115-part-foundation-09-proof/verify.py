"""RE-001 #3906. Static #115 ELF and two fresh Rust objects, run from root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

EXPECTED_TESTS_EXACT = ['debug', 'test ascii_step_peels_or_scans_to_first_high_bit ... ok', 'test lone_lead_after_ascii_matches_scalar_rejection_kind ... ok', 'test resume_after_multibyte_then_reject_or_truncate_across_pair ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test accepts_empty_ascii_and_valid_multibyte_boundaries ... ok', 'test distinguishes_truncated_eof_from_bad_continuation_error_len ... ok', 'test rejects_invalid_lead_bytes_and_overlong_and_surrogates ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'release', 'test ascii_step_peels_or_scans_to_first_high_bit ... ok', 'test lone_lead_after_ascii_matches_scalar_rejection_kind ... ok', 'test resume_after_multibyte_then_reject_or_truncate_across_pair ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test accepts_empty_ascii_and_valid_multibyte_boundaries ... ok', 'test distinguishes_truncated_eof_from_bad_continuation_error_len ... ok', 'test rejects_invalid_lead_bytes_and_overlong_and_surrogates ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_EXACT else 'tests.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if tests_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
    raise AssertionError('tests.log exact mismatch')


if not __debug__:
    raise RuntimeError('Run without -O')
source = Path('src/node115-utf8-admission')
node = Path('artifacts/node/115/hl-node').read_bytes()
leaf = 0x16815e0
caller = 0x15689d0
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, base):
    ops = {i.address: i for i in decoder.disasm(data, base)}
    assert b''.join(bytes(i.bytes) for i in ops.values()) == data
    for i in ops.values():
        if i.mnemonic.startswith('j'):
            assert i.operands[0].imm in ops
    return ops


def rip(i):
    mem = i.operands[-1].mem
    assert mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


def show(ops, start, end):
    for a, i in ops.items():
        if start <= a < end and i.mnemonic != 'nop':
            print(f'{a:08x} {bytes(i.bytes).hex():22} {i.mnemonic} {i.op_str}'.rstrip())


def check_table(actual, expected):
    if actual != expected:
        raise ValueError('width table differs')


print('RE-001 #3906 python3 -B research/work-items/RE-001-node115-part-foundation-09-proof/verify.py')
print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
assert sha(node) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('#115', sha(node))
for name in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/dispatch.rs', 'tests/dispatch.rs'):
    print(name, sha((source / name).read_bytes()))
ss = sections(node)
_, frames = eh_frame_records(node, ss)


def read(va, size):
    s, = [s for s in ss if s['type'] != 8 and s['address'] <= va
          and va + size <= s['address'] + s['size']]
    off = s['offset'] + va - s['address']
    return node[off:off + size]


def body(start, end):
    f, = [f for f in frames if f['start'] < end and start < f['end']]
    assert (f['start'], f['end']) == (start, end)
    data = read(start, end - start)
    ops = decode(data, start)
    print('FDE', hex(start), hex(end), len(data), len(ops), sha(data))
    return ops


c = body(caller, 0x1568b1b)
v = body(leaf, 0x16817d7)
show(c, 0x1568a5d, 0x1568a83)
assert c[0x1568a77].mnemonic == 'call'
slot = rip(c[0x1568a77])
assert slot == 0x64dfca8
rela, = [s for s in ss if s['name'] == '.rela.dyn']
rows = struct.iter_unpack('<QQq', read(rela['address'], rela['size']))
assert [(info, value) for addr, info, value in rows if addr == slot] == [(8, leaf)]
print('R_X86_64_RELATIVE', hex(slot), '->', hex(leaf))
show(v, leaf, 0x1681695)
table = rip(v[0x168160b])
assert table == 0x46ebe7
expected = read(table, 256)
assert not any(i.mnemonic == 'call' for i in v.values())

with tempfile.TemporaryDirectory(dir='work') as tmp:
    objects = []
    for n in range(2):
        path = Path(tmp) / f'{n}.o'
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib',
                        '-O', '--emit=obj', source / 'src/dispatch.rs', '-o', path], check=True)
        objects.append(path.read_bytes())
    assert objects[0] == objects[1]
    print('two identical objects', sha(objects[0]))
    obj = ELFFile(io.BytesIO(objects[0]))
    text, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and 'first_lead' in s.name]
    data, = [s for s in obj.iter_sections() if s.name.startswith('.rodata.') and 'WIDTHS' in s.name]
    rels = obj.get_section_by_name('.rela' + text.name)
    r, = rels.iter_relocations()
    sym = obj.get_section(rels['sh_link']).get_symbol(r['r_info_sym'])
    assert obj.get_section(sym['st_shndx']).name == data.name
    assert (r['r_offset'], r['r_info_type'], r['r_addend'], sym['st_value']) == (0xac, 2, -4, 0)
    rust = decode(text.data(), 0)
    print('first_lead', len(text.data()), 'bytes, PC32 +0xac -> WIDTHS -4')
    show(rust, 0, len(text.data()))
    check_table(data.data(), expected)
    print('width table', hex(table), '256/256', sha(expected))
    bad = bytearray(data.data())
    bad[0xf5] = 4
    try:
        check_table(bad, expected)
    except ValueError as exc:
        print('rejected F5 width 0 -> 4:', exc)
    else:
        raise AssertionError('accepted corrupt table')

# Compare both mixed-block decisions, including opposite branch polarities.
for ops, mask, pair, acc, reg, branch, dest, step in (
    (v, 0x1681612, 0x1681659, 'r9', 'r11', 'je', 0x1681650, 0x1681650),
    (rust, 0x18, 0x60, 'r11', 'r8', 'jne', 0x82, 0x72),
):
    assert ops[mask].op_str == f'{reg}, 0x8080808080808080'
    for off, mnemonic, args in (
        (0, 'mov', f'{acc}, qword ptr [rsi + rcx + 8]'),
        (5, 'or', f'{acc}, qword ptr [rsi + rcx]'),
        (9, 'test', f'{acc}, {reg}'),
        (12, branch, hex(dest)),
        (step - pair, 'add', 'rcx, 0x10'),
    ):
        i = ops[pair + off]
        assert (i.mnemonic, i.op_str) == (mnemonic, args)
print('PASS paired loads, mask, zero advances by 16, mixed falls back')

# Exercise the actual integration test against an independently compiled
# source mutation. Only our crate is executed, in a temporary directory.
with tempfile.TemporaryDirectory(dir='work') as tmp:
    root = Path(tmp)
    for name in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/dispatch.rs', 'tests/dispatch.rs'):
        dest = root / name
        dest.parent.mkdir(exist_ok=True)
        dest.write_bytes((source / name).read_bytes())
    unit = root / 'src/dispatch.rs'
    code = unit.read_text()
    assert code.count('0x8080_8080_8080_8080') == 1
    unit.write_text(code.replace('0x8080_8080_8080_8080', '0x8080_8080_8080_8000'))
    result = subprocess.run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '-j2',
                             '--release', '--test', 'dispatch', 'ascii_step',
                             '--target-dir', 'target'], cwd=root, capture_output=True, text=True)
    assert result.returncode == 101 and 'ascii_step_peels_or_scans_to_first_high_bit ... FAILED' in result.stdout, result
    assert 'left: (16, None)' in result.stdout and 'right: (8, Some(0))' in result.stdout, result
    print('rejected cleared low mask byte for 7f*8 80 7f*7')
    for line in result.stdout.splitlines():
        if line.strip().startswith(('left:', 'right:', 'test result:')):
            print(line.split('; finished')[0])
