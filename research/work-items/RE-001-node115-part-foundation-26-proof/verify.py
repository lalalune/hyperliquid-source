"""Offline #115 caller differential. Only independent Rust is compiled and run."""
import hashlib
import itertools
from pathlib import Path
import random
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LEAF = 0x45514d0
ENTRY = 0x3d6ec5d
MASK = (1 << 64) - 1
SIGN = 1 << 63
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def decode(f, elf, record, cie, aug, start, size):
    eh = elf.get_section_by_name('.eh_frame')
    delta = eh['sh_offset'] - eh['sh_addr']
    f.seek(cie + delta)
    # Both CIEs encode R as DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    assert f.read(len(aug)) == aug
    f.seek(record + delta)
    length, back, rel, extent = struct.unpack('<IIiI', f.read(16))
    assert length >= 12 and record + 4 - back == cie
    assert (record + 8 + rel, extent) == (start, size)
    text = elf.get_section_by_name('.text')
    assert 0 <= start - text['sh_addr'] <= text['sh_size'] - size
    f.seek(start + text['sh_offset'] - text['sh_addr'])
    body = f.read(size)
    code = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in code.values()) == size
    print(f'FDE {record:#x} CIE {cie:#x} [{start:#x},{start+size:#x})',
          hashlib.sha256(body).hexdigest())
    return code


def walk(code, words, visited):
    # Only flags consumed before the next flag writer are modeled.
    regs = dict(rbp=0, r12=0, r13=0)
    pc = ENTRY
    args = []
    for _ in range(600):
        if pc == 0x3d6ec69:
            return 'Alternate'
        if pc == 0x3d6ed12:
            return 'Missing'
        visited.add(pc)
        ins = code[pc]
        op = ins.mnemonic
        pc += ins.size
        operands = ins.operands

        def reg(x):
            name = ins.reg_name(x.reg)
            return {'eax': 'rax', 'al': 'rax', 'edx': 'rdx', 'esi': 'rsi'}.get(name, name)

        def read(x):
            if x.type == cs.CS_OP_IMM:
                return x.imm
            if x.type == cs.CS_OP_REG:
                return regs[reg(x)] & ((1 << (8*x.size)) - 1)
            m = x.mem
            assert not m.index and regs[ins.reg_name(m.base)] == 0
            assert m.disp in (0, 8, 16, 24) and x.size == 8
            return words[m.disp // 8]

        if op == 'call':
            target = read(operands[0])
            if target == LEAF:
                resume, pc = pc, target
            else:
                assert target == (0x3c6d260 if args else 0x3c6d3d0)
                args.append(regs['rsi'])
                if len(args) == 2:
                    return 'Row { first: %d, second: %d }' % tuple(args)
                # Assume normal return preserving R12 and R14.
        elif op == 'ret':
            pc = resume
        elif op == 'neg':
            overflow = read(operands[0]) == SIGN
            regs[reg(operands[0])] = -read(operands[0]) & MASK
        elif op == 'jno':
            if not overflow:
                pc = read(operands[0])
        elif op in ('cmp', 'test'):
            a, b = map(read, operands)
            equal, below = (a == b, a < b) if op == 'cmp' else ((a & b) == 0, False)
        elif op.startswith('j'):
            if {'je': equal, 'jne': not equal, 'jae': not below, 'jb': below,
                    'ja': not below and not equal}[op]:
                pc = read(operands[0])
        elif op != 'nop':
            dst, src = operands
            key = reg(dst)
            b = 0 if op == 'xor' else read(src)
            if op == 'mov':
                regs[key] = b
            elif op == 'xor':
                assert key == reg(src)
                regs[key] = 0
            elif op.startswith('cmov'):
                if {'cmovb': below, 'cmovae': not below,
                        'cmova': not below and not equal}[op]:
                    regs[key] = b
            else:
                a = read(dst)
                if op == 'add':
                    value = a + b
                elif op == 'sub':
                    value = a - b
                elif op == 'shr':
                    value = a >> b
                elif op == 'shl':
                    value = a << b
                else:
                    raise ValueError(op)
                regs[key] = value & MASK
    raise ValueError('unexpected control flow')


EXPECTED_OFFLINE_LOG_EXACT = ['Linux x86_64', 'Python 3.12.3', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'python3 research/work-items/RE-001-node115-part-foundation-26-proof/verify.py', 'RE-001 #3906 5.0.7 0.32', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'FDE 0x126017c CIE 0x103d604 [0x3d6e9d0,0x3d6edcd) ee40ef8aec16ded04185eef50953578e1a267842eba0176ba30261f9fbb51a1f', 'FDE 0xecfb5c CIE 0xca6ed8 [0x45514d0,0x4551523) 00bc78a91f54a791f2a241c7673c49ffbba6874ef36928bb474faa0f94add03b', '3d6ec5d 4c8b7d00 mov r15, qword ptr [rbp]', '3d6ec61 4c89f8 mov rax, r15', '3d6ec64 48f7d8 neg rax', '3d6ec67 7147 jno 0x3d6ecb0', '3d6ecb0 be01000000 mov esi, 1', '3d6ecb5 4889ef mov rdi, rbp', '3d6ecb8 e813287e00 call 0x45514d0', '3d6ecbd a801 test al, 1', '3d6ecbf 7551 jne 0x3d6ed12', '3d6ecc1 4989d6 mov r14, rdx', '3d6ecc4 483b5518 cmp rdx, qword ptr [rbp + 0x18]', '3d6ecc8 7348 jae 0x3d6ed12', '3d6ecca 4c037510 add r14, qword ptr [rbp + 0x10]', '3d6ecce 4d39fe cmp r14, r15', '3d6ecd1 b800000000 mov eax, 0', '3d6ecd6 490f43c7 cmovae rax, r15', '3d6ecda 4929c6 sub r14, rax', '3d6ecdd 49c1e606 shl r14, 6', '3d6ece1 4c037508 add r14, qword ptr [rbp + 8]', '3d6ece5 4c89ef mov rdi, r13', '3d6ece8 4c89f6 mov rsi, r14', '3d6eceb e8e0e6efff call 0x3c6d3d0', '3d6ecf0 4983c620 add r14, 0x20', '3d6ecf4 4c89e7 mov rdi, r12', '3d6ecf7 4c89f6 mov rsi, r14', '3d6ecfa e861e5efff call 0x3c6d260', '45514d0 488b4f18 mov rcx, qword ptr [rdi + 0x18]', '45514d4 4885c9 test rcx, rcx', '45514d7 7429 je 0x4551502', '45514d9 488b37 mov rsi, qword ptr [rdi]', '45514dc 488b7f10 mov rdi, qword ptr [rdi + 0x10]', '45514e0 31c0 xor eax, eax', '45514e2 4839f7 cmp rdi, rsi', '45514e5 4889f2 mov rdx, rsi', '45514e8 480f42d0 cmovb rdx, rax', '45514ec 4829fa sub rdx, rdi', '45514ef 4801f2 add rdx, rsi', '45514f2 4839ca cmp rdx, rcx', '45514f5 722b jb 0x4551522', '45514f7 4883f901 cmp rcx, 1', '45514fb 750d jne 0x455150a', '45514fd 31d2 xor edx, edx', '45514ff 31c0 xor eax, eax', '4551501 c3 ret', '4551502 b801000000 mov eax, 1', '4551507 31d2 xor edx, edx', '4551509 c3 ret', '455150a 31c0 xor eax, eax', '455150c 31d2 xor edx, edx', '455150e 6690 nop', '4551510 4889ce mov rsi, rcx', '4551513 48d1ee shr rsi, 1', '4551516 4801f2 add rdx, rsi', '4551519 4829f1 sub rcx, rsi', '455151c 4883f901 cmp rcx, 1', '4551520 77ee ja 0x4551510', '4551522 c3 ret', 'visited 57 instructions across 3174 inputs', 'corrupt cmovae -> cmova (8, 100, 5, 4) Row { first: 100, second: 132 } vs Row { first: 612, second: 644 }', 'Rust vs decoded slice: 3174 matches, 0 differences', 'cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-bounded-offset/Cargo.toml', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.01s', '     Running unittests lib.rs (src/node115-bounded-offset/target/debug/deps/node115_bounded_offset-fde693a65cca6bbe)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/adversarial.rs (src/node115-bounded-offset/target/debug/deps/adversarial-0f10f81dee0de321)', '', 'running 2 tests', 'test head_equals_capacity_seam_and_length_one_clamp ... ok', 'test zero_length_dominates_all_capacity_and_head_extremes ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/caller.rs (src/node115-bounded-offset/target/debug/deps/caller-5fccaff61ea9f775)', '', 'running 3 tests', 'test alternate_precedes_empty ... ok', 'test single_subtraction_and_address_wrap ... ok', 'test last_before_seam_and_first_after_wrap ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_vectors.rs (src/node115-bounded-offset/target/debug/deps/target_vectors-eda98d6b7462a4df)', '', 'running 2 tests', 'test static_target_relation_boundary_vectors ... ok', 'test matches_the_instruction_loop_for_u64_inputs ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_bounded_offset', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    if not __debug__:
        raise RuntimeError("run without -O")
    print('RE-001 #3906', cs.__version__, elftools.__version__)
    with open('artifacts/node/115/hl-node', 'rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
        assert digest == DIGEST
        print(digest)
        f.seek(0)
        elf = ELFFile(f)
        caller = decode(f, elf, 0x126017c, 0x103d604,
                        bytes.fromhex('1c00000000000000017a504c5200017810079b11244b051b1b'),
                        0x3d6e9d0, 1021)
        leaf = decode(f, elf, 0xecfb5c, 0xca6ed8,
                      bytes.fromhex('1400000000000000017a5200017810011b'), LEAF, 83)
    code = {a: i for a, i in caller.items()
            if ENTRY <= a < 0x3d6ec69 or 0x3d6ecb0 <= a < 0x3d6ecff} | leaf
    assert caller[0x3d6ecb8].operands[0].imm == LEAF
    assert all(a in caller for a in (0x3d6ec69, 0x3d6ed12))
    for a, i in code.items():
        print(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())

    values = [0, 1, 3, 4, 5, 8, 9, SIGN-1, SIGN, SIGN+1, MASK]
    cases = list(itertools.product(values, [100, MASK-15], values, values))
    rng = random.Random(11526)
    cases.extend(tuple(rng.getrandbits(64) for _ in range(4)) for _ in range(512))
    seen = set()
    expected = [walk(code, words, seen) for words in cases]
    assert seen == set(code)
    print('visited', len(seen), 'instructions across', len(cases), 'inputs')
    site = 0x3d6ecd6
    damaged = bytearray(code[site].bytes)
    assert damaged[2] == 0x43
    damaged[2] = 0x47
    mutant = dict(code)
    mutant[site] = next(decoder.disasm(bytes(damaged), site))
    seam = (8, 100, 5, 4)
    wrong = walk(mutant, seam, set())
    right = expected[cases.index(seam)]
    assert wrong != right
    print('corrupt cmovae -> cmova', seam, right, 'vs', wrong)

    with tempfile.TemporaryDirectory(dir='work') as tmp:
        tmp = Path(tmp)
        lib = tmp / 'liboffset.rlib'
        source = tmp / 'rows.rs'
        exe = tmp / 'rows'
        source.write_text('''fn main() {
    for words in &[
''' + ''.join(f'        {list(w)},\n' for w in cases) + '''
    ] {
        println!("{:?}", offset::select_row(*words));
    }
}
''')
        rust = ['rustc', '+1.95.0', '--edition=2021', '-O']
        subprocess.run(rust + ['--crate-name=offset', '--crate-type=rlib',
                              'src/node115-bounded-offset/lib.rs', '-o', lib], check=True)
        subprocess.run(rust + [source, '--extern', f'offset={lib}', '-o', exe], check=True)
        rows = subprocess.check_output([exe], text=True).splitlines()
        assert len(rows) == len(expected)
        for words, actual, want in zip(cases, rows, expected):
            assert actual == want, (words, actual, want)
        print('Rust vs decoded slice:', len(rows), 'matches, 0 differences')


if __name__ == '__main__':
    main()
