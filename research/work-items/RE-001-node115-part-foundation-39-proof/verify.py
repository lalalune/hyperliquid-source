"""Offline RE-001 #3906 collector exception map. Run at repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from, pack_into
from subprocess import check_output

import capstone
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 Linux AMD64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'capstone 5.0.7 pyelftools 0.32', 'rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', 'cargo +1.95.0 build --offline --locked --release -j2 --manifest-path research/work-items/RE-008-node115-latency-ema-projection/collector-growth/Cargo.toml --target-dir work/p39', 'rustc +1.95.0 --edition=2021 -Clto=thin -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Cllvm-args=-inline-threshold=100 --extern node115_latency_ema_projection=work/p39/release/deps/libnode115_latency_ema_projection-466a0329b8c28311.rlib --extern tikv_jemallocator=work/p39/release/deps/libtikv_jemallocator-909576d0ea4157eb.rlib -L dependency=work/p39/release/deps research/work-items/RE-001-node115-part-foundation-39-proof/unwind.rs -o work/p39/probe', 'work/p39/probe', 'prior=0 valid_capacity=4', 'prior=0 invalid=Err probe=unwind', 'prior=1 valid_capacity=4', 'prior=1 invalid=Err probe=unwind', 'prior=4 valid_capacity=8', 'prior=4 invalid=Err probe=unwind', 'prior=5 valid_capacity=8', 'prior=5 invalid=Err probe=unwind', 'prior=8 valid_capacity=16', 'prior=8 invalid=Err probe=unwind', 'prior=9 valid_capacity=16', 'prior=9 invalid=Err probe=unwind', '0x725a0 e83bffffff call 0x724e0', '0x72512 e809d2ffff call 0x6f720', 'pc=0x5b80ea0 fde=0x13c12f4 50000000f43c3800a4fb7b042e02000004a37603ff410e10420e18420e20420e28420e30410e38470e900283078c068d058e048f03860203db010e38410e30420e28420e20420e18420e10410e08410e90020000 lsda=0x3f89a8 ffff011700b0020000b0021f890400fe021b870400990395010000', 'pc=0x6f720 fde=0x26ffc 50000000bc1800001c8704002e020000043fe1feff410e10420e18420e20420e28420e30410e38470e900283078c068d058e048f03860203db010e38410e30420e28420e20420e18420e10410e08410e90020000 lsda=0x1514c ffff011700b0020000b0021f890400fe021b870400990395010000', 'equal CIE excluding personality displacement, CFI 63/63 incl padding, LSDA 27/27', '0x4d55b90 e80bb3e200 call 0x5b80ea0', '0x5a328d8 660f2ec8 ucomisd xmm1, xmm0', '0x5a328dc 7502 jne 0x5a328e0', '0x5a328de 7b13 jnp 0x5a328f3', '0x5a328e0 660f2ec8 ucomisd xmm1, xmm0', '0x5a328e4 0f86d5000000 jbe 0x5a329bf', '0x5a328ea f20f104310 movsd xmm0, qword ptr [rbx + 0x10]', '0x5a328ef f20f5ec1 divsd xmm0, xmm1', '0x5a329bf 488d3dfe43a3fa lea rdi, [rip - 0x55cbc02]', '0x5a329c6 488d156bb29c00 lea rdx, [rip + 0x9cb26b]', '0x5a329cd be21000000 mov esi, 0x21', '0x5a329d2 ff1558cdaa00 call qword ptr [rip + 0xaacd58]', '0x5b80ec6 e865785bff 0x5138730 4next17 0x6fcf0 landing none', '0x5b80ee9 e8b218ebff 0x5a327a0 3hit17 0x72470 landing none', '0x5b80ef8 e833785bff 0x5138730 4next17 0x6fcf0 landing none', '0x5b80f3a ff1540e59500 0x64df480 _rjem_malloc 0x7a620 landing none', '0x5b80fd3 e858775bff 0x5138730 4next17 0x6fcf0 landing 0x5b810a9', '0x5b80fea e8b117ebff 0x5a327a0 3hit17 0x72470 landing 0x5b810a9', '0x5b81034 e8d729deff 0x5963a10 do_reserve_and_handle 0x714c0 landing 0x5b810a7', '0x5b810a1 ff15f1e39500 0x64df498 handle_error 0x28ffd landing none', '0x5b810c0 ff15dae39500 0x64df4a0 _rjem_sdallocx 0x7e470 landing none', 'objdump -d -j .plt artifacts/node/115/hl-node', 'objdump -d -j .plt work/p39/probe', '0x5b810c9 e882f98600 0x63f0a50 _Unwind_Resume 0xbe8f0 landing none', 'raw equal 522 placed 558/558', '0x5b810a7 eb00 jmp 0x5b810a9', '0x5b810a9 4889c3 mov rbx, rax', '0x5b810ac 488b3424 mov rsi, qword ptr [rsp]', '0x5b810b0 4885f6 test rsi, rsi', '0x5b810b3 7411 je 0x5b810c6', '0x5b810b5 488b7c2408 mov rdi, qword ptr [rsp + 8]', '0x5b810ba 48c1e605 shl rsi, 5', '0x5b810be 31d2 xor edx, edx', '0x5b810c0 ff15dae39500 call qword ptr [rip + 0x95e3da]', '0x5b810c6 4889df mov rdi, rbx', '0x5b810c9 e882f98600 call 0x63f0a50', 'corrupt LSDA rejected by route comparison ffff011700b0020000b0021f800000fe021b870400990395010000 [0, 0, 0, 0, 0, 0, 519, 0, 0, 0]', 'shortened range rejected: no row covers return PC minus one at +334']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("requires Python assertions")

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
growth = packet.parent / 'RE-008-node115-latency-ema-projection/collector-growth'
out = Path('work/p39')
exe = out / 'probe'
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert sha256(node.read_bytes()).hexdigest() == digest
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
    assert len(data) == n
    return data


def frame(elf, start):
    # Binary search the data-relative .eh_frame_hdr table in each ELF.
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    base = hdr['sh_addr']
    data = hdr.data()
    assert data[:4] == bytes.fromhex('011b033b')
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
    assert (size, va + 8 + pc, span, aug) == (80, start, 558, 4)
    cie = read(elf, va + 4 - back, 32)
    assert cie[8:19] == bytes.fromhex('017a504c5200017810079b')
    assert cie[23:25] == b'\x1b\x1b'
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
    assert s.read(3) == b'\xff\xff\x01' and uleb(s) == len(data) - 4
    rows = []
    while s.tell() < len(data):
        start, length, landing, action = [uleb(s) for _ in range(4)]
        assert not action and start + length <= 558
        rows.append((start, start + length, landing))
    for call in calls:
        # Itanium personality consults the last byte before return PC.
        pc = call.address + call.size - base - 1
        pad, = [p for a, b, p in rows if a <= pc < b]
        yield pad


def decode(elf, start, n):
    ins = list(md.disasm(read(elf, start, n), start))
    assert sum(i.size for i in ins) == n
    return ins


def show(ins):
    for i in ins:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def edge(i):
    op = i.operands[0]
    if op.type == capstone.CS_OP_IMM:
        return op.imm
    assert op.mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def resolve(elf, slots):
    result = {}
    rela = elf.get_section_by_name('.rela.dyn').data()
    for offset in range(0, len(rela), 24):
        addr, kind, addend = unpack_from('<QQq', rela, offset)
        if addr in slots:
            assert kind == 8
            result[addr] = addend
    assert result.keys() == slots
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
    assert a == b
    print('equal CIE excluding personality displacement, CFI 63/63 incl padding, LSDA 27/27')
    xref = decode(target, 0x4d55b90, 5)
    assert edge(xref[0]) == base
    show(xref + decode(target, 0x5a328d8, 27) + decode(target, 0x5a329bf, 25))
    dis = decode(target, base, 558)
    rebuilt = decode(rust, local, 558)
    calls, linked = [[i for i in seq if i.mnemonic == 'call'] for seq in (dis, rebuilt)]
    assert [i.address - base for i in calls] == [38, 73, 88, 154, 307, 330, 404, 513, 544, 553]
    assert [edge(i) for i in calls] == [
        0x5138730, 0x5a327a0, 0x5138730, 0x64df480, 0x5138730, 0x5a327a0,
        0x5963a10, 0x64df498, 0x64df4a0, 0x63f0a50]
    assert resolve(target, {0x64df480, 0x64df498, 0x64df4a0}) == {
        0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
    names = ['4next17', '3hit17', '4next17', '_rjem_malloc', '4next17', '3hit17',
             'do_reserve_and_handle', 'handle_error', '_rjem_sdallocx', '_Unwind_Resume']
    got = resolve(rust, {edge(linked[j]) for j in (3, 7, 8)})
    raw = read(elf=rust, va=local, n=558)
    placed = bytearray(raw)
    pads = list(routes(a[2], calls, base))
    assert pads == [0, 0, 0, 0, 521, 521, 519, 0, 0, 0]
    for i, j, name, pad in zip(calls, linked, names, pads, strict=True):
        assert i.address - base == j.address - local and i.size == j.size
        dest = got.get(edge(j), edge(j))
        if name == '_Unwind_Resume':
            for path, addr in ((node, edge(i)), (exe, dest)):
                assert f'{addr:016x} <_Unwind_Resume@plt>:' in run('objdump', '-d', '-j', '.plt', path)
        else:
            assert any(s['st_value'] == dest and name in s.name for s in syms)
        print(hex(i.address), i.bytes.hex(), hex(edge(i)), name, hex(dest),
              'landing', hex(base + pad) if pad else 'none')
        pack_into('<i', placed, i.address - base + i.size - 4, edge(i) - (i.address + i.size))
    original = read(target, base, 558)
    assert placed == original
    print('raw equal', sum(x == y for x, y in zip(original, raw)), 'placed 558/558')
    show([i for i in dis if i.address >= base + 519])
    assert edge(next(i for i in dis if i.address == base + 519)) == base + 521
    bad = bytearray(a[2])
    # Zero the first protected range's landing offset using two ULEB bytes.
    assert bad[12:14] == b'\x89\x04'
    bad[12:14] = b'\x80\x00'
    changed = list(routes(bad, calls, base))
    assert changed == pads[:4] + [0, 0] + pads[6:]
    print('corrupt LSDA rejected by route comparison', bad.hex(), changed)
    # The projected row call ends exactly at offset 335 (exclusive).
    short = bytearray(a[2])
    assert short[11] == 31
    short[11] -= 1
    try:
        list(routes(short, calls, base))
    except ValueError:
        print('shortened range rejected: no row covers return PC minus one at +334')
    else:
        raise AssertionError('accepted truncated cleanup range')
