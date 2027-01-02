"""Offline RE-001 #3906 collector exception map. Run at repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from, pack_into
from subprocess import check_output

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires Python assertions")

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
growth = packet.parent / 'RE-008-node115-latency-ema-projection/collector-growth'
out = Path('work/p39')
exe = out / 'probe'
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not (sha256(node.read_bytes()).hexdigest() == digest):
    raise AssertionError()
print('RE-001 #3906 Linux AMD64 #115', digest)
print('capstone', capstone.__version__, 'pyelftools', elftools.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def run(*args):
    print(*args)
    return check_output(args, text=True)


def build():
    print(run('rustc', '+1.95.0', '-V').strip())
    run('cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j2',
        '--manifest-path', growth / 'Cargo.toml', '--target-dir', out)
    deps = out / 'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '-Clto=thin', '-Copt-level=3',
            '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Cllvm-args=-inline-threshold=100']
    for name in ['node115_latency_ema_projection', 'tikv_jemallocator']:
        lib, = deps.glob(f'lib{name}-*.rlib')
        args.extend(['--extern', f'{name}={lib}'])
    run(*args, '-L', f'dependency={deps}', packet / 'unwind.rs', '-o', exe)
    print(run(exe), end='')


def read(elf, va, n):
    offset, = elf.address_offsets(va, n)
    elf.stream.seek(offset)
    data = elf.stream.read(n)
    if not (len(data) == n):
        raise AssertionError()
    return data


def frame(elf, start):
    # Binary search the data-relative .eh_frame_hdr table in each ELF.
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    base = hdr['sh_addr']
    data = hdr.data()
    if not (data[:4] == bytes.fromhex('011b033b')):
        raise AssertionError()
    lo, hi = 0, unpack_from('<I', data, 8)[0]
    while lo < hi:
        mid = (lo + hi) // 2
        pc, ptr = unpack_from('<ii', data, 12 + 8 * mid)
        if base + pc == start:
            break
        if base + pc < start:
            lo = mid + 1
        else:
            hi = mid
    else:
        raise ValueError('no FDE')
    va = base + ptr
    fde = read(elf, va, 84)
    size, back, pc, span, aug, disp = unpack_from('<IIiIBi', fde)
    if not ((size, va + 8 + pc, span, aug) == (80, start, 558, 4)):
        raise AssertionError()
    cie = read(elf, va + 4 - back, 32)
    if not (cie[8:19] == bytes.fromhex('017a504c5200017810079b')):
        raise AssertionError()
    if not (cie[23:25] == b'\x1b\x1b'):
        raise AssertionError()
    lsda = va + 17 + disp
    table = read(elf, lsda, 27)
    print(f'pc={start:#x} fde={va:#x} {fde.hex()} lsda={lsda:#x} {table.hex()}')
    return cie[:19] + cie[23:], fde[21:], table


def uleb(stream):
    value = 0
    for shift in range(0, 35, 7):
        byte, = stream.read(1)
        value |= (byte & 127) << shift
        if byte < 128:
            return value
    raise ValueError('bad ULEB')


def routes(data, calls, base):
    s = BytesIO(data)
    if not (s.read(3) == b'\xff\xff\x01' and uleb(s) == len(data) - 4):
        raise AssertionError()
    rows = []
    while s.tell() < len(data):
        start, length, landing, action = [uleb(s) for _ in range(4)]
        if not (not action and start + length <= 558):
            raise AssertionError()
        rows.append((start, start + length, landing))
    for call in calls:
        # Itanium personality consults the last byte before return PC.
        pc = call.address + call.size - base - 1
        pad, = [p for a, b, p in rows if a <= pc < b]
        yield pad


def decode(elf, start, n):
    ins = list(md.disasm(read(elf, start, n), start))
    if not (sum(i.size for i in ins) == n):
        raise AssertionError()
    return ins


def show(ins):
    for i in ins:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def edge(i):
    op = i.operands[0]
    if op.type == capstone.CS_OP_IMM:
        return op.imm
    if not (op.mem.base == capstone.x86.X86_REG_RIP):
        raise AssertionError()
    return i.address + i.size + op.mem.disp


def resolve(elf, slots):
    result = {}
    rela = elf.get_section_by_name('.rela.dyn').data()
    for offset in range(0, len(rela), 24):
        addr, kind, addend = unpack_from('<QQq', rela, offset)
        if addr in slots:
            if not (kind == 8):
                raise AssertionError()
            result[addr] = addend
    if not (result.keys() == slots):
        raise AssertionError()
    return result


build()
with node.open('rb') as nf, exe.open('rb') as rf:
    target, rust = ELFFile(nf), ELFFile(rf)
    syms = list(rust.get_section_by_name('.symtab').iter_symbols())
    local, = [s['st_value'] for s in syms if 'spec_from_iter' in s.name and s['st_size'] == 558]
    wrapper, = [s for s in syms if s.name == 'project_rows']
    gather, = [s for s in syms if '4hits6gather17' in s.name]
    for fn, dest in [(wrapper, gather['st_value']), (gather, local)]:
        body = decode(rust, fn['st_value'], fn['st_size'])
        branch, = [i for i in body if i.mnemonic in ('call', 'jmp')
                   and i.operands[0].type == capstone.CS_OP_IMM and edge(i) == dest]
        show([branch])
    base = 0x5b80ea0
    a = frame(target, base)
    b = frame(rust, local)
    if not (a == b):
        raise AssertionError()
    print('equal CIE excluding personality displacement, CFI 63/63 incl padding, LSDA 27/27')
    xref = decode(target, 0x4d55b90, 5)
    if not (edge(xref[0]) == base):
        raise AssertionError()
    show(xref + decode(target, 0x5a328d8, 27) + decode(target, 0x5a329bf, 25))
    dis = decode(target, base, 558)
    rebuilt = decode(rust, local, 558)
    calls, linked = [[i for i in seq if i.mnemonic == 'call'] for seq in (dis, rebuilt)]
    if not ([i.address - base for i in calls] == [38, 73, 88, 154, 307, 330, 404, 513, 544, 553]):
        raise AssertionError()
    if not ([edge(i) for i in calls] == [
        0x5138730, 0x5a327a0, 0x5138730, 0x64df480, 0x5138730, 0x5a327a0,
        0x5963a10, 0x64df498, 0x64df4a0, 0x63f0a50]):
        raise AssertionError()
    if not (resolve(target, {0x64df480, 0x64df498, 0x64df4a0}) == {
        0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}):
        raise AssertionError()
    names = ['4next17', '3hit17', '4next17', '_rjem_malloc', '4next17', '3hit17',
             'do_reserve_and_handle', 'handle_error', '_rjem_sdallocx', '_Unwind_Resume']
    got = resolve(rust, {edge(linked[j]) for j in (3, 7, 8)})
    raw = read(elf=rust, va=local, n=558)
    placed = bytearray(raw)
    pads = list(routes(a[2], calls, base))
    if not (pads == [0, 0, 0, 0, 521, 521, 519, 0, 0, 0]):
        raise AssertionError()
    for i, j, name, pad in zip(calls, linked, names, pads, strict=True):
        if not (i.address - base == j.address - local and i.size == j.size):
            raise AssertionError()
        dest = got.get(edge(j), edge(j))
        if name == '_Unwind_Resume':
            for path, addr in ((node, edge(i)), (exe, dest)):
                if not (f'{addr:016x} <_Unwind_Resume@plt>:' in run('objdump', '-d', '-j', '.plt', path)):
                    raise AssertionError()
        else:
            if not (any(s['st_value'] == dest and name in s.name for s in syms)):
                raise AssertionError()
        print(hex(i.address), i.bytes.hex(), hex(edge(i)), name, hex(dest),
              'landing', hex(base + pad) if pad else 'none')
        pack_into('<i', placed, i.address - base + i.size - 4, edge(i) - (i.address + i.size))
    original = read(target, base, 558)
    if not (placed == original):
        raise AssertionError()
    print('raw equal', sum(x == y for x, y in zip(original, raw)), 'placed 558/558')
    show([i for i in dis if i.address >= base + 519])
    if not (edge(next(i for i in dis if i.address == base + 519)) == base + 521):
        raise AssertionError()
    bad = bytearray(a[2])
    # Zero the first protected range's landing offset using two ULEB bytes.
    if not (bad[12:14] == b'\x89\x04'):
        raise AssertionError()
    bad[12:14] = b'\x80\x00'
    changed = list(routes(bad, calls, base))
    if not (changed == pads[:4] + [0, 0] + pads[6:]):
        raise AssertionError()
    print('corrupt LSDA rejected by route comparison', bad.hex(), changed)
    # The projected row call ends exactly at offset 335 (exclusive).
    short = bytearray(a[2])
    if not (short[11] == 31):
        raise AssertionError()
    short[11] -= 1
    try:
        list(routes(short, calls, base))
    except ValueError:
        print('shortened range rejected: no row covers return PC minus one at +334')
    else:
        raise AssertionError('accepted truncated cleanup range')
