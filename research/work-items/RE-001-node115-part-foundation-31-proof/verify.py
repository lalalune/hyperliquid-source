"""Static node #115 operand extraction and sparse non-null length vectors."""
from pathlib import Path
import hashlib
import struct
import sys
import subprocess

import capstone

packet = Path(__file__).resolve().parent
root = packet.parents[2]
sys.path.insert(0, str(root / 'tools'))
from checksum_selector2_rust import native_record, rol, MASK32

EXPECTED_TESTS_TXT_EXACT = ['    Finished `release` profile [optimized] target(s) in 0.01s', '     Running unittests src/lib.rs (work/f31/cargo/release/deps/node115_buffer_hash32-42065034663929b6)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/length_rollover.rs (work/f31/cargo/release/deps/length_rollover-91e910ed04988f04)', '', 'running 1 test', 'test nonnull_length_rollover ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.08s', '', '     Running tests/target_emulation.rs (work/f31/cargo/release/deps/target_emulation-564a85322da09796)', '', 'running 1 test', 'test hashes_match_target_rows ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_vectors.rs (work/f31/cargo/release/deps/target_vectors-140cc6f06f02f208)', '', 'running 2 tests', 'test matches_known_xxh32_reference_vectors_and_null_pointer_contract ... ok', 'test sixteen_byte_stripe_loop_unaligned_and_tail_boundaries ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_TXT_EXACT else 'tests.txt'

EXPECTED_OFFLINE_TXT_EXACT = ['    Finished `release` profile [optimized] target(s) in 0.01s', '     Running tests/length_rollover.rs (work/f31/cargo/release/deps/length_rollover-91e910ed04988f04)', 'RE-001 #3906 Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE 0x61da8b0 0x61daa52 b2d5ccf56d670650affce9c0efa1fe0ce5eaaf92543d3b3658fd03350f9675b8', 'FDE 0x616bca0 0x616bd51 be940db36c40290321b93a1c386040a55c14fd0beab8a1c5de9688c1ad3674f2', 'leaf reachable instructions 110', '0x616bcbe 4080ff02 cmp dil, 2', '0x616bcc2 0f8580000000 jne 0x616bd48', '0x616bccc 4889de mov rsi, rbx', '0x616bccf 4889ef mov rdi, rbp', '0x616bcd2 31d2 xor edx, edx', '0x616bcd6 e9d5eb0600 jmp 0x61da8b0', '0x61da8c4 4989f0 mov r8, rsi', '0x61da8c7 4189f1 mov r9d, esi', '0x61da8cc 4883fe0f cmp rsi, 0xf', '0x61da8d0 0f86ae000000 jbe 0x61da984', '0x61da8d8 4e8d5407f1 lea r10, [rdi + r8 - 0xf]', '0x61da8fe 4883c010 add rax, 0x10', '0x61da945 4c39d0 cmp rax, r10', '0x61da948 72ae jb 0x61da8f8', '0x61da94a 498d40f0 lea rax, [r8 - 0x10]', '0x61da952 4883e0f0 and rax, 0xfffffffffffffff0', '0x61da956 4883c010 add rax, 0x10', '0x61da95a 4939ca cmp r10, rcx', '0x61da962 480f42c1 cmovb rax, rcx', '0x61da968 4183e00f and r8d, 0xf', '0x61da972 4801c7 add rdi, rax', '0x61da981 4401c8 add eax, r9d', 'first stripe e8c04c8dffffffff00000000173fb372 then zero stripes preserve all four zeros', 'flip bit 0 at offset 4294967312 6f1eaea4', 'cargo +1.95.0 test --release --locked --offline -j2 --manifest-path src/node115-buffer-hash32/Cargo.toml --target-dir work/f31/cargo --test length_rollover -- --ignored --nocapture', 'running 1 test', 'vector 4294967295 370d4d77', 'vector 4294967296 00000000', 'vector 4294967297 cf65b03e', 'vector 4294967300 e39bc5a3', 'vector 4294967311 da3ddae5', 'vector 4294967312 3c1f704e', 'vector 4294967313 be2e2f74', 'vector corrupt 6f1eaea4', 'test nonnull_length_rollover ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.08s', 'PASS 7 non-null lengths, 6 truncated-length controls, 1 changed suffix']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if tests_txt_exact_mismatch(open(_exact_dir / 'tests.txt').read().splitlines()):
    raise AssertionError('tests.txt exact mismatch')
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


target = (root / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(target).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
leaf, record = native_record(target)
print('RE-001 #3906 Linux x86-64 #115', record['target_sha256'], 'capstone', capstone.__version__)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
code = {}
for owner in record['owners']:
    start = int(owner['start'], 16)
    body = leaf.image.read(start, owner['bytes'])
    code.update((i.address, i) for i in cs.disasm(body, start))
    print('FDE', owner['start'], owner['end'], owner['sha256'])
# Check both successors of each conditional edge, including the stripe backedge.
pending = [leaf.START]
seen = set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    ins = code[pc]
    assert leaf.START <= pc < leaf.END and ins.mnemonic != 'call'
    if ins.mnemonic == 'ret':
        assert pc + ins.size == leaf.END
        continue
    if ins.group(capstone.CS_GRP_JUMP):
        pending.append(ins.operands[0].imm)
    if ins.mnemonic != 'jmp':
        pending.append(pc + ins.size)
assert sum(code[a].size for a in seen) == 418
print('leaf reachable instructions', len(seen))
for pc in [0x616bcbe, 0x616bcc2, 0x616bccc, 0x616bccf, 0x616bcd2, 0x616bcd6,
           0x61da8c4, 0x61da8c7, 0x61da8cc, 0x61da8d0, 0x61da8d8,
           0x61da8fe, 0x61da945, 0x61da948, 0x61da94a, 0x61da952,
           0x61da956, 0x61da95a, 0x61da962, 0x61da968, 0x61da972, 0x61da981]:
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
assert code[0x61da948].operands[0].imm == 0x61da8f8
assert [op.size for op in code[0x61da945].operands] == [8, 8]
assert [op.size for op in code[0x61da981].operands] == [4, 4]

# A synthetic first stripe with zero post-addition values on every lane.
prefix = bytes.fromhex('e8c04c8dffffffff00000000173fb372')
for initial, word, scale in zip(leaf.initial_lanes, struct.unpack('<4I', prefix), leaf.p2):
    assert (initial + word * scale) & MASK32 == 0
print('first stripe', prefix.hex(), 'then zero stripes preserve all four zeros')
boundary = 1 << 32
suffix = bytes(range(1, 18))


def sparse_hash(size, tail):
    # Skip the invariant zero run. Only the stripe straddled by the end
    # of the input or the new suffix can contribute after the first stripe.
    lanes = [0] * 4
    if size < boundary:
        tail = bytes(size % 16)
    elif len(tail) >= 16:
        for j, word in enumerate(struct.unpack_from('<4I', tail)):
            lanes[j] = rol(word * leaf.p2[j] & MASK32, leaf.rotations[j]) * leaf.p1[j] & MASK32
        tail = tail[16:]
    assert len(tail) == size % 16
    v = (size + sum(rol(x, r) for x, r in zip(lanes, leaf.combine))) & MASK32
    for j in range(len(tail) // 4):
        word = int.from_bytes(tail[:4], 'little')
        v = rol((v + word * leaf.word_p3[j]) & MASK32, leaf.word_rot[j]) * leaf.word_p4[j] & MASK32
        tail = tail[4:]
    for j, byte in enumerate(tail):
        v = rol((v + byte * leaf.byte_p5[j]) & MASK32, leaf.byte_rot[j]) * leaf.byte_p1[j] & MASK32
    return leaf.finish(v)


expected = []
for delta in [-1, 0, 1, 4, 15, 16, 17]:
    n = boundary + delta
    tail = suffix[:max(delta, 0)]
    v = sparse_hash(n, tail)
    expected.append(f'vector {n} {v:08x}')
    if delta >= 0:
        assert v != leaf.hash((prefix + b'\0')[:delta], 0)
bad = sparse_hash(n, suffix[:-1] + b'\x10')
assert bad != v
print('flip bit 0 at offset 4294967312', f'{bad:08x}')
expected.append(f'vector corrupt {bad:08x}')
cmd = ['cargo', '+1.95.0', 'test', '--release', '--locked', '--offline', '-j2',
       '--manifest-path', 'src/node115-buffer-hash32/Cargo.toml',
       '--target-dir', 'work/f31/cargo', '--test', 'length_rollover',
       '--', '--ignored', '--nocapture']
print(' '.join(cmd))
result = subprocess.run(cmd, cwd=root, text=True, stdout=subprocess.PIPE, check=True)
print(result.stdout.strip())
actual = [line for line in result.stdout.splitlines() if line.startswith('vector ')]
if actual != expected:
    raise ValueError((expected, actual))
print('PASS 7 non-null lengths, 6 truncated-length controls, 1 changed suffix')
