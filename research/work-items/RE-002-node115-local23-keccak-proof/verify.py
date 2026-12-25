"""Static x86-64 caller evidence. Run from repository root."""
from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_RSP, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('Run without -O')

HERE = Path(__file__).parent
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
P, U, F = 0x5cda380, 0x5cda910, 0x5cdad40
COPY = 0x64df508
RC = 0x94c518
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    assert digest(data) == expected
    return data


node = checked(Path('artifacts/node/115/hl-node'), TARGET)
print('node115', TARGET)
elf = ELFFile(BytesIO(node))
text = elf.get_section_by_name('.text')
base, code = text['sh_addr'], text.data()
hdr = elf.get_section_by_name('.eh_frame_hdr')
h, table = hdr['sh_addr'], hdr.data()
assert table[:4] == bytes.fromhex('011b033b')
rows = list(struct.iter_unpack('<ii', table[12:]))
assert len(rows) == struct.unpack_from('<I', table, 8)[0]
starts = [h + x for x, _ in rows]
assert starts == sorted(starts)


def extent(pc):
    i = bisect_right(starts, pc) - 1
    fde = h + rows[i][1]
    frame = elf.get_section_by_name('.eh_frame')
    off = fde - frame['sh_addr']
    assert 0 <= off <= frame['sh_size'] - 16
    rel, size = struct.unpack_from('<iI', node, frame['sh_offset'] + off + 8)
    start = fde + 8 + rel
    assert starts[i] == start <= pc < start + size <= base + len(code)
    return start, start + size


def body(start):
    lo, hi = extent(start)
    assert lo == start
    return code[lo-base:hi-base]


prior = HERE.parent / 'RE-002-node115-p256-keccak-sha2-link'
report = json.loads(checked(prior / 'linked-comparison.json',
    'ba3e162d3bfbae8d70f879803ddb35a60eba7702a3b41636ebd806488303a1b4'))
archive = checked(prior / 'linked-code.bin',
    'c54470630c6570212addd0df51dcf64d04d4dfa5c17900499c2c7bdb799966b5')
assert report['target_sha256'] == TARGET
rela = elf.get_section_by_name('.rela.dyn')
slots = {}
for slot, kind, add in struct.iter_unpack('<QQq', rela.data()):
    if kind == 8 and add in (P, U, F):
        assert add not in slots
        slots[add] = slot
    if slot == COPY:
        assert kind & 0xffffffff == 6
        assert elf.get_section(rela['sh_link']).get_symbol(kind >> 32).name == 'memcpy'
        slots['memcpy'] = slot
assert slots == {P: 0x64ecb70, U: 0x64e0148, F: 0x64e0150, 'memcpy': COPY}
for va, name in [(P, 'keccakf'), (U, 'update'), (F, 'finalize')]:
    rec, = [r for r in report['records'] if r['start'] == va]
    assert 'tiny_keccak' in rec['symbol'] and name in rec['symbol']
    target = body(va)
    src = archive[rec['offset']:rec['offset']+len(target)]
    assert va + len(target) == rec['end']
    assert digest(src) == digest(target) == rec['sha256'] and src == target
    print(name, hex(slots[va]), hex(va), len(src), digest(src))


def rip(ins):
    op = ins.operands[-1]
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and not op.mem.index
    return ins.address + ins.size + op.mem.disp


for va in U, F:
    sites = [i.address for i in md.disasm(body(va), va)
             if i.mnemonic == 'call' and i.operands[0].type == X86_OP_MEM
             and rip(i) == slots[P]]
    assert len(sites) == 2
    print('direct GOT permutation', *(hex(x) for x in sites))
assert any(i.mnemonic == 'lea' and i.operands[-1].mem.base == X86_REG_RIP
           and rip(i) == RC for i in md.disasm(body(P), P))


def compare(directory, vendor, version):
    lib = Path('src') / vendor / 'vendor' / ('keccak-' + version)
    assert ('version = "' + version + '"') in (lib / 'Cargo.toml').read_text()
    cfg = directory / 'libcfg_if.rlib'
    crate = directory / 'libkeccak.rlib'
    obj = directory / 'probe.o'

    def build(*args):
        subprocess.run(['rustc', '+1.95.0', '--target', 'x86_64-unknown-linux-gnu',
                        '-O', *args], check=True)

    build('--edition=2018', '--crate-type=rlib', '--crate-name=cfg_if',
          'src/net-utils/vendor/cfg-if-1.0.5/src/lib.rs', '-o', cfg)
    build('--edition=2024', '--crate-name=keccak', '--crate-type=rlib',
          '--cfg', 'keccak_backend="soft"', '--extern', f'cfg_if={cfg}',
          lib / 'src/lib.rs', '-o', crate)
    build('--edition=2024', '--crate-type=lib', '--emit=obj', '-L', f'dependency={directory}',
          '--extern', f'keccak={crate}', HERE / 'probe.rs', '-o', obj)
    e = ELFFile(BytesIO(obj.read_bytes()))
    raw = e.get_section_by_name('.text.permute').data()
    rel = e.get_section_by_name('.rela.text.permute')
    r, = rel.iter_relocations()
    sym = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
    rc = e.get_section(sym['st_shndx']).data()
    assert len(rc) == 192 and node.find(rc) == RC and node.count(rc) == 2
    assert sym['st_value'] == 0 and r['r_info_type'] == 2 and r['r_addend'] == -4
    pos = r['r_offset']
    linked = bytearray(raw)
    assert raw[pos:pos+4] == bytes(4)
    struct.pack_into('<i', linked, pos, RC - 4 - (P + pos))
    target = body(P)
    assert linked != target and len(linked) != len(target)
    print(version, 'RC', digest(rc), 'PC32', hex(pos), 'length', len(raw),
          'raw', digest(raw), 'placed', digest(linked),
          'equal-in-overlap', sum(a == b for a, b in zip(linked, target)), '/', len(target))


for vendor, version in [('node115-db', '0.2.2'), ('node115-l1-block-number-precompile', '0.2.4')]:
    with TemporaryDirectory(dir='work') as tmp:
        compare(Path(tmp), vendor, version)


def references():
    hits = {slots[U]: [], slots[F]: []}
    pos = code.find(b'\xff\x15')
    while pos >= 0:
        pc = base + pos
        dest = pc + 6 + struct.unpack_from('<i', code, pos + 2)[0]
        if dest in hits:
            hits[dest].append(pc)
        pos = code.find(b'\xff\x15', pos + 1)
    return hits[slots[U]], hits[slots[F]]


def stack(op):
    return op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and not op.mem.index


def check_pair(start, data, update, final):
    # Decode from the unwind start, then track stack addresses through the three calls.
    seq = []
    for ins in md.disasm(data, start):
        seq.append(ins)
        if ins.address >= final:
            break
    assert seq[-1].address == final
    j = next(i for i, ins in enumerate(seq) if ins.address == update)
    k = max(i for i in range(max(0, j-36), j) if seq[i].mnemonic == 'mov'
            and stack(seq[i].operands[0]) and seq[i].operands[1].type == X86_OP_IMM
            and seq[i].operands[1].imm == 136)
    state = seq[k].operands[0].mem.disp - 208
    flag, one = seq[k+1].operands
    assert seq[k].operands[0].size == 8 and seq[k+1].mnemonic == 'mov'
    assert stack(flag) and flag.mem.disp == state + 216 and flag.size == 2
    assert one.type == X86_OP_IMM and one.imm == 1
    regs = {'rsp': 0, 'r13': 'r13', 'rbp': 'rbp'}
    calls = []
    width = None
    for ins in seq[k+2:]:
        if ins.mnemonic == 'call':
            calls.append((ins.address, rip(ins), regs.get('rdi'), regs.get('rsi'), width))
            regs = {r: v for r, v in regs.items() if r in ('rsp','rbx','rbp','r12','r13','r14','r15')}
            width = None
            continue
        assert ins.mnemonic in ('mov', 'lea')
        dst, src = ins.operands
        if dst.type == X86_OP_MEM:
            assert stack(dst) and dst.mem.disp + dst.size <= state
            continue
        reg = ins.reg_name(dst.reg)
        assert reg != 'rsp'
        assert dst.size == 8 or reg in ('edx', 'al')
        if reg in ('rdx', 'edx'):
            width = src.imm if src.type == X86_OP_IMM else None
        if ins.mnemonic == 'lea':
            assert stack(src)
            regs[reg] = src.mem.disp
        elif src.type == X86_OP_REG:
            regs[reg] = regs.get(ins.reg_name(src.reg))
        else:
            regs[reg] = None
    u, copy, f = calls
    assert u[:2] == (update, slots[U]), 'update slot'
    if update in (0x36c9d5a, 0x4fadee9):
        assert u[2] == 'r13'
    else:
        assert u[2] == state
    assert copy[1] == COPY and copy[3:] == (u[2], 224)
    if update in (0x4fadee9, 0x5a373c8):
        assert copy[2] == ('rbp' if update == 0x4fadee9 else 'r13')
    else:
        assert abs(copy[2] - state) >= 224
    assert f[:3] == (final, slots[F], copy[2]) and f[3] is not None
    assert f[4] == 32, 'output length'
    return copy[0], u[2], copy[2], f[3]


updates, finals = references()
assert len(updates) == len(finals) == 135
owners = set()
print('FDE update memcpy finalize stack(state,copy,out) [hex]')
for u, f in zip(updates, finals):
    start, end = extent(u)
    assert u < f < end
    owners.add(start)
    try:
        cp, state, dest, out = check_pair(start, body(start), u, f)
    except Exception:
        print('failed', hex(u))
        raise
    print(' '.join(v if isinstance(v, str) else f'{v:x}' for v in (start, u, cp, f, state, dest, out)))
assert len(owners) == 119
print('pairs', len(updates), 'FDEs', len(owners))
u, f = updates[0], finals[0]
start, _ = extent(u)
bad = bytearray(body(start))
pos = bad.rindex(b'\xba\x20\x00\x00\x00', u-start, f-start) + 1
bad[pos] = 31
try:
    check_pair(start, bytes(bad), u, f)
except AssertionError as exc:
    assert str(exc) == 'output length'
    print('rejected', hex(start + pos), '32 -> 31', exc)
else:
    raise AssertionError('corruption accepted')

bad = bytearray(body(start))
struct.pack_into('<i', bad, u-start+2, slots[F] - (u + 6))
try:
    check_pair(start, bytes(bad), u, f)
except AssertionError as exc:
    assert str(exc) == 'update slot'
    print('rejected', hex(u), 'update -> finalize', exc)
else:
    raise AssertionError('wrong slot accepted')
