"""Offline RE-002 #3929. Run from repo root."""
import hashlib
import io
import json
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REV = '59807616e1fa2540724bfbac14d7976d7e4a3860'
HELPER = 0x16817e0
SLOT = 0x64df570
root = Path('research/work-items')
inventory = json.loads((root / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
facts = json.loads((root / 'RE-002-build-provenance/provenance-115.json').read_text())
node = Path(inventory['target']['path']).read_bytes()
assert hashlib.sha256(node).hexdigest() == inventory['target']['sha256'] == SHA
assert REV in [f['value'] for f in facts['facts']]
elf = ELFFile(io.BytesIO(node))
assert b'rustc version 1.95.0 (59807616e 2026-04-14)' in elf.get_section_by_name('.comment').data()
print(SHA, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)


def read(section, va, n):
    s = elf.get_section_by_name(section)
    off = va - s['sh_addr']
    assert 0 <= off <= s.data_size - n
    pos = s['sh_offset'] + off
    return node[pos:pos+n]


rel = {p: a for p, info, a in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
       if info == 8}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def body(va, fde):
    # Both pinned CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    size, back, disp, n = struct.unpack('<IIiI', read('.eh_frame', fde, 16))
    cie = fde + 4 - back
    enc = {0xca6ed8: 16, 0x103d604: 24}[cie]
    assert read('.eh_frame', cie + enc, 1) == b'\x1b'
    assert size >= 12 and fde + 8 + disp == va
    buf = read('.text', va, n)
    ins = {a: (m, op) for a, _, m, op in md.disasm_lite(buf, va)}
    print(f'FDE {fde:#x} {va:#x}+{n} decoded={len(ins)}')
    return buf, ins


def replay():
    def rust(*args):
        return subprocess.check_output(['rustc', '+1.95.0', *args], text=True).strip()

    assert REV in rust('-Vv')
    src = Path(rust('--print', 'sysroot')) / 'lib/rustlib/src/rust/library/core/src/slice/index.rs'
    assert hashlib.sha256(src.read_bytes()).hexdigest() == 'a0bfeaa6feb406ea78de3bbaa78f78f5ad63020b4ace4c6d85bfe570885c9f67'
    lib = Path(rust('--print', 'target-libdir')) / 'libcore-120cbae4e86ec454.rlib'
    member, = [s for s in subprocess.check_output(['ar', 't', lib], text=True).splitlines()
               if s.endswith('.o')]
    obj = subprocess.check_output(['ar', 'p', lib, member])
    digest = hashlib.sha256(obj).hexdigest()
    assert digest == 'd9de26ab4919f58f58b75e9030a0d3fe3e5e9a249cdb79aa9cfd1ab639b29cba'
    print(rust('-V'), member, digest)
    core = ELFFile(io.BytesIO(obj))
    sec, = [s for s in core.iter_sections() if s.name.startswith('.text.')
            and s.name.endswith('5slice5index16slice_index_fail')]
    code = bytearray(sec.data())
    target, ins = body(HELPER, 0xcc31bc)
    assert ins[HELPER+11] == ('jbe', '0x1681828')
    assert ins[0x168182b] == ('ja', '0x168186d')
    assert ins[0x1681830] == ('jbe', '0x168186d')
    got = {'7Display3fmt': (0x64e0a98, 0x1689420), '9panic_fmt': (0x64df6b8, 0x1680e80)}
    ro = elf.get_section_by_name('.rodata')
    data = ro.data()
    fixes = list(core.get_section_by_name('.rela' + sec.name).iter_relocations())
    assert len(fixes) == 9
    print('object unequal bytes', sum(a != b for a, b in zip(code, target)))
    for r in fixes:
        sym = core.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        off = r['r_offset']
        assert r['r_addend'] == -4
        if r['r_info_type'] == 9:
            name, = [k for k in got if sym.name.endswith(k)]
            addr, dest = got[name]
            assert rel[addr] == dest
            name += f'->{dest:#x}'
        else:
            assert r['r_info_type'] == 2
            i = sym['st_value']
            msg = core.get_section(sym['st_shndx']).data()[i:i+sym['st_size']]
            assert msg and data.count(msg) == 1
            addr = ro['sh_addr'] + data.index(msg)
            name = repr(msg)
        struct.pack_into('<i', code, off, addr - (HELPER + off + 4))
        print(f'+{off:#x} {addr:#x}', name)
    assert code == target
    print('relinked 200/200, no mask')


def sequence(ins, start, expected):
    keys = list(ins)
    i = keys.index(start)
    actual = [' '.join(ins[a]) for a in keys[i:i+len(expected)]]
    assert actual == expected, actual
    return keys[i+len(expected)-1]


def edge(ins, block, call, expected, args, raw=None):
    assert ins[block][0] == 'lea' and ins[block][1].startswith('rcx, [rip')
    loc = block + 7 + struct.unpack('<i', read('.text', block+3, 4))[0]
    n, line, col = struct.unpack('<QII', read('.data.rel.ro', loc+8, 16))
    path = read('.rodata', rel[loc], n).decode()
    assert (path, line, col) == expected
    if args:
        assert sequence(ins, block+7, args) == list(ins)[list(ins).index(call)-1]
    else:
        assert block+7 == call
    assert ins[call][0] == 'call'
    raw = read('.text', call, 6) if raw is None else raw
    assert raw[:2] == b'\xff\x15'
    slot = call + 6 + struct.unpack('<i', raw[2:])[0]
    if slot != SLOT or rel.get(slot) != HELPER:
        raise ValueError('wrong slice callee')
    print(f'{call:#x} via {slot:#x}->{HELPER:#x} rcx={loc:#x}', path, line, col)


def tcp(va, fde, start, block, base, length, count, ptr, other):
    _, ins = body(va, fde)
    mem = lambda off: f'qword ptr [{base} + {off:#x}]'
    sequence(ins, start, [
        'cmp rax, 0x3d0900', 'mov ecx, 0x3d0900', 'cmovb rcx, rax',
        f'mov {mem(count)}, rcx', 'add rcx, rdi', 'mov rsi, 0xffffffffffffffff',
        'cmovae rsi, rcx', 'cmovae rsi, rcx', f'mov rdx, {mem(length)}',
        'cmp rsi, rdx', f'ja {block:#x}', f'mov rcx, {mem(other)}',
        'sub rsi, rdi', f'add rdi, {mem(ptr)}'])
    print(f'guard {start:#x} {base} count={count:#x} len={length:#x} ptr={ptr:#x}')
    edge(ins, block, block+7, ('net_utils/src/tcp/read.rs', 51, 47), [])


if not __debug__:
    raise RuntimeError('assertions required')
replay()
tcp(0x2b788e0, 0x1185f50, 0x2b799f6, 0x2b79c69, 'rbx', 0x70, 0x80, 0x68, 0x40)
tcp(0x2cad9b0, 0x1196788, 0x2cb0d20, 0x2cb17a0, 'r12', 0x4f8, 0x508, 0x4f0, 0x4c8)
tcp(0x5ab4390, 0x13ae534, 0x5ab56fa, 0x5ab597c, 'rbx', 0x70, 0x80, 0x68, 0x40)
_, ins = body(0x2cdbb90, 0xd8c2bc)
sequence(ins, 0x2cdbb96, ['movzx eax, byte ptr [rdi + 0x32]', 'movzx r8d, byte ptr [rdi + 0x33]',
                         'cmp r8b, al', 'jb 0x2cdbc6e', 'cmp r8b, al', 'jne 0x2cdbbc3'])
sequence(ins, 0x2cdbbc3, ['cmp r8b, 0x13', 'jae 0x2cdbc56', 'lea rcx, [rdi + 0x20]',
                         'sub r8, rax', 'add rcx, rax'])
sequence(ins, 0x2cdbc0e, ['cmp r8, rdx', 'ja 0x2cdbc43'])
for group, directory, file in [('forks', 'hyper-fork', 'src/proto/h1/encode.rs'),
                               ('vendored', 'bytes', 'src/buf/chain.rs')]:
    assert any(x['directory'] == directory and file in x['source_files'] for x in inventory[group])
edge(ins, 0x2cdbc43, 0x2cdbc50, ('/home/ubuntu/hl/code_Mainnet/z_vendor/bytes/src/buf/chain.rs', 168, 45),
     ['mov rdi, r8', 'mov rsi, rdx'])
fork = ('z_forks/hyper-fork/src/proto/h1/encode.rs', 300, 20)
args = ['mov edx, 0x12', 'mov rdi, rax', 'mov rsi, r8']
edge(ins, 0x2cdbc56, 0x2cdbc68, fork, args)
bad = bytearray(read('.text', 0x2cdbc68, 6))
struct.pack_into('<i', bad, 2, 0x64dfa30 - 0x2cdbc6e)
assert rel[0x64dfa30] == 0x16862c0
try:
    edge(ins, 0x2cdbc56, 0x2cdbc68, fork, args, bad)
except ValueError as err:
    print('corrupt call redirected to len_mismatch_fail rejected:', err)
else:
    raise AssertionError('corrupt call accepted')
