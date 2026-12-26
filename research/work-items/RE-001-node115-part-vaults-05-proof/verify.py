"""Offline differential check of the membership search. Run from repo root."""
import hashlib
import runpy
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

EXPECTED_OFFLINE_EXACT = ['RE-010 #3925 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'RE-001 #3925 part-vaults-05 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'FDE 0x44ae810 0x44af2e1', '0x44aed93 ff15d7830302 call qword ptr [rip + 0x20383d7]', '0x44aed99 498b9fa8040000 mov rbx, qword ptr [r15 + 0x4a8]', '0x44aeda0 4889d8 mov rax, rbx', '0x44aeda3 4c29e8 sub rax, r13', '0x44aeda6 0f8090030000 jo 0x44af13c', '0x44aedac 498987a8040000 mov qword ptr [r15 + 0x4a8], rax', '0x44aedb3 488d8d8c000000 lea rcx, [rbp + 0x8c]', '0x44aedba 8b4110 mov eax, dword ptr [rcx + 0x10]', '0x44aedbd 89842490000000 mov dword ptr [rsp + 0x90], eax', '0x44aedc4 0f1001 movups xmm0, xmmword ptr [rcx]', '0x44aedc7 0f29842480000000 movaps xmmword ptr [rsp + 0x80], xmm0', '0x44aedcf 488db42480000000 lea rsi, [rsp + 0x80]', '0x44aedd7 4c89ff mov rdi, r15', '0x44aedda 4c89ea mov rdx, r13', '0x44aeddd e8be40fcff call 0x4472ea0', '0x64e7170 relative 0x447db40', 'FDE 0x447db40 0x447df3c', '0x447dc36 498bae28010000 mov rbp, qword ptr [r14 + 0x128]', '0x447dc3d 4885ed test rbp, rbp', '0x447dc40 4c89742438 mov qword ptr [rsp + 0x38], r14', '0x447dc45 0f84ab000000 je 0x447dcf6', '0x447dc4b 498b8630010000 mov rax, qword ptr [r14 + 0x130]', '0x447dc52 4889442408 mov qword ptr [rsp + 8], rax', '0x447dc57 4c8d6c2410 lea r13, [rsp + 0x10]', '0x447dc5c 4c8b35ed1e0602 mov r14, qword ptr [rip + 0x2061eed]', '0x447dc63 0fb785e6000000 movzx eax, word ptr [rbp + 0xe6]', '0x447dc6a 4889442440 mov qword ptr [rsp + 0x40], rax', '0x447dc6f 8d048500000000 lea eax, [rax*4]', '0x447dc76 4c8d2480 lea r12, [rax + rax*4]', '0x447dc7a 49f7dc neg r12', '0x447dc7d 48c7c3ffffffff mov rbx, 0xffffffffffffffff', '0x447dc84 41bf08000000 mov r15d, 8', '0x447dc8a 660f1f440000 nop word ptr [rax + rax]', '0x447dc90 4b8d043c lea rax, [r12 + r15]', '0x447dc94 4883f808 cmp rax, 8', '0x447dc98 7436 je 0x447dcd0', '0x447dc9a 498d342f lea rsi, [r15 + rbp]', '0x447dc9e ba14000000 mov edx, 0x14', '0x447dca3 4c89ef mov rdi, r13', '0x447dca6 41ffd6 call r14', '0x447dca9 4898 cdqe', '0x447dcab 4885c0 test rax, rax', '0x447dcae 0f98c1 sets cl', '0x447dcb1 0f9fc0 setg al', '0x447dcb4 28c8 sub al, cl', '0x447dcb6 48ffc3 inc rbx', '0x447dcb9 4983c714 add r15, 0x14', '0x447dcbd 3c01 cmp al, 1', '0x447dcbf 74cf je 0x447dc90', '0x447dcc1 0fb6c0 movzx eax, al', '0x447dcc4 85c0 test eax, eax', '0x447dcc6 0f847c000000 je 0x447dd48', '0x447dccc eb07 jmp 0x447dcd5', '0x447dcce 6690 nop', '0x447dcd0 488b5c2440 mov rbx, qword ptr [rsp + 0x40]', '0x447dcd5 488b442408 mov rax, qword ptr [rsp + 8]', '0x447dcda 4883e801 sub rax, 1', '0x447dcde 0f82f1010000 jb 0x447ded5', '0x447dce4 4889442408 mov qword ptr [rsp + 8], rax', '0x447dce9 488bacdde8000000 mov rbp, qword ptr [rbp + rbx*8 + 0xe8]', '0x447dcf1 e96dffffff jmp 0x447dc63', '0x447dcf6 31ed xor ebp, ebp', '0x447dcf8 498d8628010000 lea rax, [r14 + 0x128]', '0x447dcff 488b4c2410 mov rcx, qword ptr [rsp + 0x10]', '0x447dd04 488b742430 mov rsi, qword ptr [rsp + 0x30]', '0x447dd09 488b5608 mov rdx, qword ptr [rsi + 8]', '0x447dd0d 4889542470 mov qword ptr [rsp + 0x70], rdx', '0x447dd12 8b5610 mov edx, dword ptr [rsi + 0x10]', '0x447dd15 89542478 mov dword ptr [rsp + 0x78], edx', '0x447dd19 4889442448 mov qword ptr [rsp + 0x48], rax', '0x447dd1e 48896c2450 mov qword ptr [rsp + 0x50], rbp', '0x447dd23 48c744245800000000 mov qword ptr [rsp + 0x58], 0', '0x447dd2c 48895c2460 mov qword ptr [rsp + 0x60], rbx', '0x447dd31 48894c2468 mov qword ptr [rsp + 0x68], rcx', '0x447dd36 488dbc2498000000 lea rdi, [rsp + 0x98]', '0x447dd3e 488d742448 lea rsi, [rsp + 0x48]', '0x447dd43 e878b228ff call 0x3708fc0', 'FDE 0x447db40 0x447df3c', '0x447ded5 4c8b742438 mov r14, qword ptr [rsp + 0x38]', '0x447deda e919feffff jmp 0x447dcf8', 'FDE 0x4472ea0 0x447329a', '0x4472f96 498bae28010000 mov rbp, qword ptr [r14 + 0x128]', '0x4472f9d 4885ed test rbp, rbp', '0x4472fa0 4c89742438 mov qword ptr [rsp + 0x38], r14', '0x4472fa5 0f84ab000000 je 0x4473056', '0x4472fab 498b8630010000 mov rax, qword ptr [r14 + 0x130]', '0x4472fb2 4889442408 mov qword ptr [rsp + 8], rax', '0x4472fb7 4c8d6c2410 lea r13, [rsp + 0x10]', '0x4472fbc 4c8b358dcb0602 mov r14, qword ptr [rip + 0x206cb8d]', '0x4472fc3 0fb785e6000000 movzx eax, word ptr [rbp + 0xe6]', '0x4472fca 4889442440 mov qword ptr [rsp + 0x40], rax', '0x4472fcf 8d048500000000 lea eax, [rax*4]', '0x4472fd6 4c8d2480 lea r12, [rax + rax*4]', '0x4472fda 49f7dc neg r12', '0x4472fdd 48c7c3ffffffff mov rbx, 0xffffffffffffffff', '0x4472fe4 41bf08000000 mov r15d, 8', '0x4472fea 660f1f440000 nop word ptr [rax + rax]', '0x4472ff0 4b8d043c lea rax, [r12 + r15]', '0x4472ff4 4883f808 cmp rax, 8', '0x4472ff8 7436 je 0x4473030', '0x4472ffa 498d342f lea rsi, [r15 + rbp]', '0x4472ffe ba14000000 mov edx, 0x14', '0x4473003 4c89ef mov rdi, r13', '0x4473006 41ffd6 call r14', '0x4473009 4898 cdqe', '0x447300b 4885c0 test rax, rax', '0x447300e 0f98c1 sets cl', '0x4473011 0f9fc0 setg al', '0x4473014 28c8 sub al, cl', '0x4473016 48ffc3 inc rbx', '0x4473019 4983c714 add r15, 0x14', '0x447301d 3c01 cmp al, 1', '0x447301f 74cf je 0x4472ff0', '0x4473021 0fb6c0 movzx eax, al', '0x4473024 85c0 test eax, eax', '0x4473026 0f847c000000 je 0x44730a8', '0x447302c eb07 jmp 0x4473035', '0x447302e 6690 nop', '0x4473030 488b5c2440 mov rbx, qword ptr [rsp + 0x40]', '0x4473035 488b442408 mov rax, qword ptr [rsp + 8]', '0x447303a 4883e801 sub rax, 1', '0x447303e 0f82f1010000 jb 0x4473235', '0x4473044 4889442408 mov qword ptr [rsp + 8], rax', '0x4473049 488bacdde8000000 mov rbp, qword ptr [rbp + rbx*8 + 0xe8]', '0x4473051 e96dffffff jmp 0x4472fc3', '0x4473056 31ed xor ebp, ebp', '0x4473058 498d8628010000 lea rax, [r14 + 0x128]', '0x447305f 488b4c2410 mov rcx, qword ptr [rsp + 0x10]', '0x4473064 488b742430 mov rsi, qword ptr [rsp + 0x30]', '0x4473069 488b5608 mov rdx, qword ptr [rsi + 8]', '0x447306d 4889542470 mov qword ptr [rsp + 0x70], rdx', '0x4473072 8b5610 mov edx, dword ptr [rsi + 0x10]', '0x4473075 89542478 mov dword ptr [rsp + 0x78], edx', '0x4473079 4889442448 mov qword ptr [rsp + 0x48], rax', '0x447307e 48896c2450 mov qword ptr [rsp + 0x50], rbp', '0x4473083 48c744245800000000 mov qword ptr [rsp + 0x58], 0', '0x447308c 48895c2460 mov qword ptr [rsp + 0x60], rbx', '0x4473091 48894c2468 mov qword ptr [rsp + 0x68], rcx', '0x4473096 488dbc2498000000 lea rdi, [rsp + 0x98]', '0x447309e 488d742448 lea rsi, [rsp + 0x48]', '0x44730a3 e8185f29ff call 0x3708fc0', 'FDE 0x4472ea0 0x447329a', '0x4473235 4c8b742438 mov r14, qword ptr [rsp + 0x38]', '0x447323a e919feffff jmp 0x4473058', '00000000064dfb50 R_X86_64_GLOB_DAT  memcmp@GLIBC_2.2.5', 'null credit 0 cases 1 hits 0 distinct outcomes 1 first/last empty empty', 'null credit 1 cases 1 hits 0 distinct outcomes 1 first/last empty empty', 'full credit 0 cases 258 hits 11 distinct outcomes 13 first/last 600004000 0 600004000 11', 'full credit 1 cases 258 hits 11 distinct outcomes 13 first/last 600004000 0 600004000 11', 'internal credit 0 cases 256 hits 23 distinct outcomes 25 first/last 600004200 0 600004600 8', 'internal credit 1 cases 256 hits 23 distinct outcomes 25 first/last 600004200 0 600004600 8', 'lib.rs e6a0dac39b175324a11ab182e6f088bf329a69fce60e3d3f63bd81865be3884d', 'amount.rs 7f0e550d40db4fc797f957de47872abe50f7703c1aa51f36f4bf48b5c26956d8', 'replay.py e310f39f443ab48d41e758b1bf002f26d10b07bb5e3bc245fb617d1a5babc88d', 'risk_position_update115.py 3f4095d14e97d5281cadafb83e2db4a7d738350823a5515c6398adc200ab5e50', 'rustc 1.95.0 (59807616e 2026-04-14)', 'opt 0 compare bytes 20 target cases 1030 differences 0 corrupt rejected 3/3 cbb7a777e45ed382c652d57433b8ca764eeeae222ef7d5589555dfc527b33863', 'opt 3 compare bytes 20 target cases 1030 differences 0 corrupt rejected 3/3 cbb7a777e45ed382c652d57433b8ca764eeeae222ef7d5589555dfc527b33863', 'opt 3 compare bytes 19 target cases 1030 differences 956 corrupt rejected 3/3 da0f37336b00d8125d76fc15c9047686d86216c7164649fed925812182e3c0a8']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


assert __debug__
here = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
prior = here.parent / 'RE-001-node115-vault-weight-update/base-movements/replay.py'
g = runpy.run_path(str(prior))
base, image, vm, mem = (g[k] for k in ('base', 'image', 'vm', 'mem'))
ctx, user, row, bucket = (g[k] for k in ('ctx', 'user', 'row', 'bucket'))
di, si, dx, ax = (g[k] for k in ('RDI', 'RSI', 'RDX', 'RAX'))
tree = ctx + 0x4000
print('RE-001 #3925 part-vaults-05', base['digest'])
window = base['window']
caller = window(0x44ae810, 0x44af2e1, 0x44aed93, 0x44aede2)
assert caller[0x44aed93] == ('call', 'qword ptr [rip + 0x20383d7]')
assert image.relative()[0x64e7170] == g['debit']
assert caller[0x44aeddd] == ('call', '0x4472ea0')
print('0x64e7170 relative', hex(g['debit']))
for start, end, lo, hi, miss in [
    (g['debit'], 0x447df3c, 0x447dc36, 0x447dd48, 0x447ded5),
    (g['credit'], 0x447329a, 0x4472f96, 0x44730a8, 0x4473235),
]:
    assert image.exact_fde(start) == (start, end)
    rows = window(start, end, lo, hi)
    assert rows[hi-5] == ('call', '0x3708fc0')
    assert rows[lo+0x90] == ('je', hex(hi))
    assert rows[lo+0xa8] == ('jb', hex(miss))
    window(start, end, miss, miss+10)
rel = sp.check_output(['objdump', '-R', 'artifacts/node/115/hl-node'], text=True)
symbol, = [r for r in rel.splitlines() if r.startswith('00000000064dfb50 ')]
assert 'GLOB_DAT' in symbol and 'memcmp@' in symbol
print(symbol)
mem.statics[0x64dfb50] = 0x12345678


def evaluate(credit, key, ledger, nodes):
    mem.reset(0x10000)
    mem.put_bytes(ctx, ledger)
    mem.put_bytes(tree, nodes)
    mem.put_bytes(user, key)
    mem.put_bytes(bucket-8, struct.pack('<Q', 1))
    mem.put_bytes(row, bytes(152))
    inserts = []

    def compare(m):
        a, b, n = (m.regs[i] for i in (di, si, dx))
        assert n == 20 and mem.bytes_at(a, n) == key
        rhs = mem.bytes_at(b, n)
        m.regs[ax] = next((x-y for x, y in zip(key, rhs) if x != y), 0) & 0xffffffff

    def insert(m):
        p = m.regs[si]
        assert mem.read(p, 8) == ctx+0x128 and mem.bytes_at(p+32, 20) == key
        leaf, height, slot = struct.unpack('<QQQ', mem.bytes_at(p+8, 24))
        assert height == 0
        inserts.append(f'{leaf:x} {slot}' if leaf else 'empty')

    vm.calls = {0x4717440: lambda m: m.regs.__setitem__(ax, 0),
                0x3ee6740: lambda m: m.regs.__setitem__(ax, bucket),
                0x3708fc0: insert}
    vm.slots = {0x12345678: compare}
    vm.run(g['credit'] if credit else g['debit'], {di: ctx, si: user, dx: 1})
    assert mem.read(row+72, 8) == (1 if credit else 2**64-1)
    assert len(inserts) <= 1
    return inserts[0] if inserts else 'hit'


def address(n):
    return bytes([0x95])*19 + bytes([n])


def node(keys, children=()):
    buf = bytearray(512)
    struct.pack_into('<H', buf, 0xe6, len(keys))
    for i, n in enumerate(keys):
        buf[8+20*i:28+20*i] = address(n)
    for i, child in enumerate(children):
        struct.pack_into('<Q', buf, 0xe8+8*i, tree+512*child)
    return buf


def fixture(nodes, height):
    ledger = bytearray(0x138)
    struct.pack_into('<QQ', ledger, 0x68, row-152, 2)
    struct.pack_into('<QQ', ledger, 0x128, tree if nodes else 0, height)
    return ledger, b''.join(nodes)


def case(key, credit, ledger, nodes):
    return struct.pack('<Q20sBB', tree, key, credit, len(nodes)//512) + ledger + nodes


inputs = bytearray()
expected = []
for name, (ledger, nodes), keys in [
    ('null', fixture([], 0), [address(0)]),
    ('full', fixture([node(range(20, 221, 20))], 0),
     [address(i) for i in range(256)] + [bytes(20), bytes([255])*20]),
    ('internal', fixture([node([80, 160], [1, 2, 3]),
                          node(range(10, 61, 10)), node(range(90, 151, 10)),
                          node(range(170, 241, 10))], 1),
     [address(i) for i in range(256)]),
]:
    for credit in (0, 1):
        answers = []
        for key in keys:
            inputs += case(key, credit, ledger, nodes)
            answers.append(evaluate(credit, key, ledger, nodes))
        print(name, 'credit', credit, 'cases', len(keys), 'hits', answers.count('hit'),
              'distinct outcomes', len(set(answers)), 'first/last', answers[0], answers[-1])
        expected.extend(answers)
# Corrupt detached storage only. No native behavior asserted for invalid trees.
bad_count = bytearray(nodes)
bad_count[0xe6] = 12
bad_child = bytearray(nodes)
bad_child[0xe8:0xf0] = bytes(8)
for corrupt in (bad_count, bad_child, nodes[:512]):
    inputs += case(bytes(20), 0, ledger, corrupt)
    expected.append('invalid')

src = Path('src/node115-vault-weight-update/lib.rs')
for path in (src, src.with_name('amount.rs'), prior, Path('tools/risk_position_update115.py')):
    print(path.name, hashlib.sha256(path.read_bytes()).hexdigest())
print(sp.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as tmp:
    root = Path(tmp)
    for level, mutant in [(0, False), (3, False), (3, True)]:
        source = src.read_text()
        if mutant:
            old = 'key.as_slice().cmp(candidate)'
            assert source.count(old) == 1
            source = source.replace(old, 'key[..19].cmp(&candidate[..19])')
        (root/'lib.rs').write_text(source)
        (root/'amount.rs').write_bytes(src.with_name('amount.rs').read_bytes())
        flags = ['rustc', '+1.95.0', '--edition=2021', '-C', f'opt-level={level}']
        sp.run(flags + ['--crate-name=weights', '--crate-type=rlib', 'lib.rs'], cwd=root, check=True)
        sp.run(flags + [here/'probe.rs', '--extern', 'weights=libweights.rlib', '-o', 'probe'],
               cwd=root, check=True)
        output = sp.check_output([root/'probe'], input=inputs)
        actual = output.decode().splitlines()
        assert actual[-3:] == ['invalid']*3
        errors = sum(x != y for x, y in zip(expected, actual, strict=True))
        print('opt', level, 'compare bytes', 19 if mutant else 20, 'target cases', len(expected)-3,
              'differences', errors, 'corrupt rejected 3/3', hashlib.sha256(output).hexdigest())
        assert (errors > 0) == mutant
