"""Run at repository root. Static ELF reads and independently built Rust only."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x2bdd3b0
CALLERS = [BASE, 0x54a45a0, 0x54a4cb0]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, what):
    if not ok:
        raise ValueError(what)


def decode(raw, start):
    body = {i.address: i for i in md.disasm(raw, start)}
    require(sum(i.size for i in body.values()) == len(raw), 'decode gap')
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in body,
                    f'nonlocal or misaligned branch at {i.address:x}')
    return body


def dest(i):
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    require(i.reg_name(op.mem.base) == 'rip', i)
    return i.address + i.size + op.mem.disp


def instruction(i):
    return i.mnemonic + ' ' + i.op_str


def ring(body, delta, shift, helper):
    # Check every instruction in the rank translation, including branch destinations.
    spec = f"""test al, 1
jne {0x2bdd74d+delta:#x}
cmp rdx, qword ptr [rbp + {0xa30+shift:#x}]
jae {0x2bdd74d+delta:#x}
add rdx, qword ptr [rbp + {0xa28+shift:#x}]
xor eax, eax
cmp rdx, r12
cmovae rax, r12
sub rdx, rax
mov rax, qword ptr [rbp + {0xa20+shift:#x}]
imul rcx, rdx, 0xd0
lea rbp, [rax + rcx]
add rbp, 0x18
cmp dword ptr [rbp], 2
mov eax, 0x81
mov ecx, 0x18
cmove ecx, eax
mov word ptr [r14], cx"""
    require(dest(body[0x2bdd6f3+delta]) == helper, 'creator helper')
    actual = [instruction(i) for a, i in body.items()
              if 0x2bdd6f8 <= a-delta < 0x2bdd743]
    require(actual == spec.splitlines(), 'rank translation')


def compare(body, reference, k):
    delta = CALLERS[k] - BASE
    shift = 0xb70 if k == 1 else 0
    helper = [0x24cd450, 0x57f8ff0, 0x57f8ff0][k]
    continuation = [0x2c3c800, 0x5591200, 0x558f9e0][k]
    ring(body, delta, shift, helper)
    # Compare through the handoff. Accept only enumerated layout/call differences.
    for a, i in reference.items():
        if a > 0x2bdd9ac:
            break
        j = body[a+delta]
        require(i.mnemonic == j.mnemonic and i.size == j.size, j)
        if i.mnemonic == 'call':
            target = {0x2bdd6f3: helper, 0x2bdd9ac: continuation}.get(a, dest(i))
            require(dest(j) == target, j)
        elif a in (0x2bdd3c9, 0x2bdd5e7, 0x2bdd5ff, 0x2bdd619, 0x2bdd6e4,
                   0x2bdd6fc, 0x2bdd705, 0x2bdd718, 0x2bdd765, 0x2bdd77a):
            disp = i.disp
            require(j.op_str == i.op_str.replace(hex(disp), hex(disp+shift)), j)
        elif a == 0x2bdd752:
            require(i.address+i.disp == j.address+j.disp and i.bytes[:2] == j.bytes[:2], j)
        else:
            require(i.bytes == j.bytes, j)
    for a, target in [(0x2bdd46e, 0x64e7878), (0x2bdd821, 0x4717440),
                      (0x2bdd85f, 0x3ee6740), (0x2bdd8af, 0x64e7880)]:
        require(dest(body[a+delta]) == target, hex(a))
    print(f'{CALLERS[k]:#x} layout +{shift:#x} derive @{0x2bdd46e+delta:#x} '
          f'creator {helper:#x} spot @{0x2bdd8af+delta:#x} handoff {continuation:#x}')


EXPECTED_TESTS_EXACT = ['   Compiling node115-vault-address v0.1.0 (/var/tmp/hl115/part-vaults-03/tree/src/node115-vault-address)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.69s', '     Running unittests src/lib.rs (work/v03-target/debug/deps/node115_vault_address-7d77c0d4ca2eaa47)', '', 'running 1 test', 'test tests::string_length_limit_is_32_bits ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/vault_address.rs (work/v03-target/debug/deps/vault_address-58eaebd5c52e68b3)', '', 'running 9 tests', 'test caller_name_limit_and_its_precedence_over_the_amount_check ... ok', 'test caller_amount_bound_and_which_value_is_reported_first ... ok', 'test request_map_keys_follow_the_order_extracted_from_the_binary ... ok', 'test scout_anchor_by_hand ... ok', 'test keccak256_published_vectors_and_chunking ... ok', 'test crate_address_differs_from_every_frozen_wrong_variant_address ... ok', 'test one_field_changed_addresses_are_all_distinct ... ok', 'test corpus_matches_frozen_oracle ... ok', 'test max_usdc_fee_has_no_influence_on_the_derivation ... ok', '', 'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.43s', '', '   Doc-tests node115_vault_address', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.04s', '     Running unittests ../../node115-sponge-permutation/lib.rs (work/v03-target/debug/deps/node115_vault_address_permutation_adapter-2b9eed37997ce938)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '     Running tests/node115.rs (work/v03-target/debug/deps/node115-0e6de50b90a2c1d9)', '', 'running 1 test', 'test full_state_matches_frozen_node115_vectors ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s', '', '   Doc-tests node115_vault_address_permutation_adapter', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Compiling node115-vault-address-permutation-adapter v0.1.0 (/var/tmp/hl115/part-vaults-03/tree/src/node115-vault-address/permutation-adapter)', '   Compiling node115-vault-address v0.1.0 (/var/tmp/hl115/part-vaults-03/tree/src/node115-vault-address)', '   Compiling node115-vault-address-probes v0.1.0 (/var/tmp/hl115/part-vaults-03/tree/src/node115-vault-address/probes)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 13.98s', '     Running unittests src/lib.rs (work/v03-target/debug/deps/node115_vault_address_probes-01a0d29f8cdc8c0e)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/probes.rs (work/v03-target/debug/deps/probes-a9991347a78af68d)', '', 'running 3 tests', 'test earlier_rejections_skip_later_probes ... ok', 'test indexed_rank_wrap_and_creator_precedence ... ok', 'test derived_key_in_later_dex_or_spot_requires_all_twenty_bytes ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', '', '   Doc-tests node115_vault_address_probes', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_EXACT else 'tests.log'

EXPECTED_OFFLINE_EXACT = ['RE-001 #3925 part-vaults-03 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', "RELATIVE [('0x64e7878', '0x46dba10'), ('0x64e7880', '0x3bfcf60')]", 'FDE 118831c [2bdd3b0,2bddab2) insns=363 9b7e007ce2c72f792943ec1071d698fb702e85c8e785404ea63986a6d13db8d2', 'FDE 13537b8 [54a45a0,54a4ca2) insns=363 af1527a867e2d1c37c639585377a5d6face7067e287bc55be431f87a41f9dda4', 'FDE 135380c [54a4cb0,54a53b2) insns=363 f087b5bdd02b7a07bc6dde39a9de1f385deb5729b315f55a737103ce45082518', 'FDE e4fbf8 [3bfcf60,3bfd012) insns=47 47301bb83124792f28b16af24c0834b7cc1c2e57baa4857e39e42964d90f8674', 'FDE e6eefc [3ee6740,3ee687c) insns=77 9fb55735a6acbcde9cff493b5bb1781d63ea497da9db06815ae4ecc60ad43c2c', 'FDE e6ef5c [3ee69c0,3ee6aec) insns=76 dcac672855f5932d46570da45e12f18a53a84c3cbd06ee07915637a61ae5b6d7', '0x2bdd3b0 layout +0x0 derive @0x2bdd46e creator 0x24cd450 spot @0x2bdd8af handoff 0x2c3c800', '0x54a45a0 layout +0xb70 derive @0x54a465e creator 0x57f8ff0 spot @0x54a4a9f handoff 0x5591200', '0x54a4cb0 layout +0x0 derive @0x54a4d6e creator 0x57f8ff0 spot @0x54a51af handoff 0x558f9e0', '2bdd45e 488dbc2480000000 lea rdi, [rsp + 0x80]', '2bdd466 488b742450 mov rsi, qword ptr [rsp + 0x50]', '2bdd46b 4889da mov rdx, rbx', '2bdd46e ff1504a49003 call qword ptr [rip + 0x390a404]', '2bdd474 0fb7842480000000 movzx eax, word ptr [rsp + 0x80]', '2bdd47c 0f10842482000000 movups xmm0, xmmword ptr [rsp + 0x82]', '2bdd484 0f29442420 movaps xmmword ptr [rsp + 0x20], xmm0', '2bdd489 8b8c2492000000 mov ecx, dword ptr [rsp + 0x92]', '2bdd490 894c2430 mov dword ptr [rsp + 0x30], ecx', '2bdd494 3da2010000 cmp eax, 0x1a2', '2bdd499 7561 jne 0x2bdd4fc', '2bdd5cb 488b4c2450 mov rcx, qword ptr [rsp + 0x50]', '2bdd5d0 8b4110 mov eax, dword ptr [rcx + 0x10]', '2bdd5d3 89842490000000 mov dword ptr [rsp + 0x90], eax', '2bdd5da f30f6f01 movdqu xmm0, xmmword ptr [rcx]', '2bdd5de 660f7f842480000000 movdqa xmmword ptr [rsp + 0x80], xmm0', '2bdd5e7 4c8ba5180a0000 mov r12, qword ptr [rbp + 0xa18]', '2bdd5ee 4c89e0 mov rax, r12', '2bdd5f1 48f7d8 neg rax', '2bdd5f4 4c896c2408 mov qword ptr [rsp + 8], r13', '2bdd5f9 0f81e5000000 jno 0x2bdd6e4', '2bdd5ff 488b85200a0000 mov rax, qword ptr [rbp + 0xa20]', '2bdd606 4885c0 test rax, rax', '2bdd609 0f843e010000 je 0x2bdd74d', '2bdd69e 0fb6c0 movzx eax, al', '2bdd6a1 85c0 test eax, eax', '2bdd6a3 4c8b7c2458 mov r15, qword ptr [rsp + 0x58]', '2bdd6a8 0f8480000000 je 0x2bdd72e', '2bdd6ae eb0d jmp 0x2bdd6bd', '2bdd6e4 488dbd180a0000 lea rdi, [rbp + 0xa18]', '2bdd6eb 488db42480000000 lea rsi, [rsp + 0x80]', '2bdd6f3 e858fd8eff call 0x24cd450', '2bdd6f8 a801 test al, 1', '2bdd6fa 7551 jne 0x2bdd74d', '2bdd6fc 483b95300a0000 cmp rdx, qword ptr [rbp + 0xa30]', '2bdd703 7348 jae 0x2bdd74d', '2bdd705 480395280a0000 add rdx, qword ptr [rbp + 0xa28]', '2bdd70c 31c0 xor eax, eax', '2bdd70e 4c39e2 cmp rdx, r12', '2bdd711 490f43c4 cmovae rax, r12', '2bdd715 4829c2 sub rdx, rax', '2bdd718 488b85200a0000 mov rax, qword ptr [rbp + 0xa20]', '2bdd71f 4869cad0000000 imul rcx, rdx, 0xd0', '2bdd726 488d2c08 lea rbp, [rax + rcx]', '2bdd72a 4883c518 add rbp, 0x18', '2bdd72e 837d0002 cmp dword ptr [rbp], 2', '2bdd732 b881000000 mov eax, 0x81', '2bdd737 b918000000 mov ecx, 0x18', '2bdd73c 0f44c8 cmove ecx, eax', '2bdd73f 6641890e mov word ptr [r14], cx', '2bdd743 4c8b6c2408 mov r13, qword ptr [rsp + 8]', '2bdd748 e919feffff jmp 0x2bdd566', '2bdd7a0 4a8b442d68 mov rax, qword ptr [rbp + r13 + 0x68]', '2bdd7a5 f30f6f8080000000 movdqu xmm0, xmmword ptr [rax + 0x80]', '2bdd7ad 660f6e4c2430 movd xmm1, dword ptr [rsp + 0x30]', '2bdd7b3 660f6e9090000000 movd xmm2, dword ptr [rax + 0x90]', '2bdd7bb 660f74442420 pcmpeqb xmm0, xmmword ptr [rsp + 0x20]', '2bdd7c1 660f74d1 pcmpeqb xmm2, xmm1', '2bdd7c5 660fdbc2 pand xmm0, xmm2', '2bdd7c9 660fd7c0 pmovmskb eax, xmm0', '2bdd7cd 3dffff0000 cmp eax, 0xffff', '2bdd7d2 0f84e1000000 je 0x2bdd8b9', '2bdd7fc 4e8b642d70 mov r12, qword ptr [rbp + r13 + 0x70]', '2bdd801 4d85e4 test r12, r12', '2bdd804 74d2 je 0x2bdd7d8', '2bdd806 4983fc01 cmp r12, 1', '2bdd80a 7494 je 0x2bdd7a0', '2bdd80c 4a8bbc2d98000000 mov rdi, qword ptr [rbp + r13 + 0x98]', '2bdd814 4a8bb42da0000000 mov rsi, qword ptr [rbp + r13 + 0xa0]', '2bdd81c 488d542460 lea rdx, [rsp + 0x60]', '2bdd821 e81a9cb301 call 0x4717440', '2bdd85f e8dc8e3001 call 0x3ee6740', '2bdd864 4885c0 test rax, rax', '2bdd867 488b4c2448 mov rcx, qword ptr [rsp + 0x48]', '2bdd86c 4889dd mov rbp, rbx', '2bdd86f 488b5c2410 mov rbx, qword ptr [rsp + 0x10]', '2bdd874 0f845effffff je 0x2bdd7d8', '2bdd87a eb3d jmp 0x2bdd8b9', '2bdd8af ff15cb9f9003 call qword ptr [rip + 0x3909fcb]', '2bdd8b5 84c0 test al, al', '2bdd8b7 7410 je 0x2bdd8c9', '2bdd8b9 6641c7061e00 mov word ptr [r14], 0x1e', '2bdd8bf 4c8b6c2408 mov r13, qword ptr [rsp + 8]', '2bdd8c4 e99dfcffff jmp 0x2bdd566', '3bfcf69 4c8bbf80030000 mov r15, qword ptr [rdi + 0x380]', '3bfcf70 4d85ff test r15, r15', '3bfcf73 743a je 0x3bfcfaf', '3bfcf75 4983ff01 cmp r15, 1', '3bfcf79 7538 jne 0x3bfcfb3', '3bfcf7b 488b8778030000 mov rax, qword ptr [rdi + 0x378]', '3bfcf82 f30f6f06 movdqu xmm0, xmmword ptr [rsi]', '3bfcf86 f30f6f4858 movdqu xmm1, xmmword ptr [rax + 0x58]', '3bfcf8b 660f74c8 pcmpeqb xmm1, xmm0', '3bfcf8f 660f6e4610 movd xmm0, dword ptr [rsi + 0x10]', '3bfcf94 660f6e5068 movd xmm2, dword ptr [rax + 0x68]', '3bfcf99 660f74d0 pcmpeqb xmm2, xmm0', '3bfcf9d 660fdbd1 pand xmm2, xmm1', '3bfcfa1 660fd7c2 pmovmskb eax, xmm2', '3bfcfa5 3dffff0000 cmp eax, 0xffff', '3bfcfaa 0f94c0 sete al', '3bfcfad eb59 jmp 0x3bfd008', '3bfcfaf 31c0 xor eax, eax', '3bfcfb1 eb55 jmp 0x3bfd008', '3bfcffd e8be992e00 call 0x3ee69c0', '3bfd002 4885c0 test rax, rax', '3bfd005 0f95c0 setne al', '3ee67cb 4869ff98000000 imul rdi, rdi, 0x98', '3ee67d2 f3410f6f19 movdqu xmm3, xmmword ptr [r9]', '3ee67d7 f30f6fa43a80000000 movdqu xmm4, xmmword ptr [rdx + rdi + 0x80]', '3ee67e0 660f74e3 pcmpeqb xmm4, xmm3', '3ee67e4 66410f6e5910 movd xmm3, dword ptr [r9 + 0x10]', '3ee67ea 660f6eac3a90000000 movd xmm5, dword ptr [rdx + rdi + 0x90]', '3ee67f3 660f74eb pcmpeqb xmm5, xmm3', '3ee67f7 660fdbec pand xmm5, xmm4', '3ee67fb 660fd7fd pmovmskb edi, xmm5', '3ee67ff 81ffffff0000 cmp edi, 0xffff', '3ee6805 7589 jne 0x3ee6790', '3ee6807 eb33 jmp 0x3ee683c', '3ee6a4b 486bff70 imul rdi, rdi, 0x70', '3ee6a4f f3410f6f19 movdqu xmm3, xmmword ptr [r9]', '3ee6a54 f30f6f643a58 movdqu xmm4, xmmword ptr [rdx + rdi + 0x58]', '3ee6a5a 660f74e3 pcmpeqb xmm4, xmm3', '3ee6a5e 66410f6e5910 movd xmm3, dword ptr [r9 + 0x10]', '3ee6a64 660f6e6c3a68 movd xmm5, dword ptr [rdx + rdi + 0x68]', '3ee6a6a 660f74eb pcmpeqb xmm5, xmm3', '3ee6a6e 660fdbec pand xmm5, xmm4', '3ee6a72 660fd7fd pmovmskb edi, xmm5', '3ee6a76 81ffffff0000 cmp edi, 0xffff', '3ee6a7c 7592 jne 0x3ee6a10', '3ee6a7e eb2c jmp 0x3ee6aac', 'rejected decoded cmovae -> cmova at 0x2bdd711: rank translation', 'Rust decisions 2520 mismatches 0 sha256 1fd14743462b34d87aec357c8dd23a40766d87d4d420c9c3a6a4ee1557f954c7']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def static():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if tests_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
        raise AssertionError('tests.log exact mismatch')
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    print('RE-001 #3925 part-vaults-03 node #115', SHA, 'capstone', cs.__version__)
    with open('artifacts/node/115/hl-node', 'rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        eh = elf.get_section_by_name('.eh_frame')
        rela = elf.get_section_by_name('.rela.dyn')
        slots = {a: x for a, t, x in struct.iter_unpack('<QQq', rela.data())
                 if t == 8 and a in (0x64e7878, 0x64e7880)}
        require(slots == {0x64e7878: 0x46dba10, 0x64e7880: 0x3bfcf60}, slots)
        print('RELATIVE', [(hex(a), hex(x)) for a, x in slots.items()])
        bodies = {}
        for start, size, va in [(BASE,1794,0x118831c), (CALLERS[1],1794,0x13537b8),
                                (CALLERS[2],1794,0x135380c), (0x3bfcf60,178,0xe4fbf8),
                                (0x3ee6740,316,0xe6eefc), (0x3ee69c0,300,0xe6ef5c)]:
            f.seek(eh['sh_offset'] + va - eh['sh_addr'])
            length, back, rel, span = struct.unpack('<IIiI', f.read(16))
            cie = va+4-back
            f.seek(eh['sh_offset'] + cie - eh['sh_addr'])
            # These two CIEs both encode PC-relative signed 32-bit starts.
            prefix = f.read(25)
            encoding = {0x103d604: 24, 0xca6ed8: 16}[cie]
            require(prefix[encoding] == 0x1b and length >= 12 and
                    (va+8+rel, span) == (start, size), 'FDE')
            f.seek(text['sh_offset'] + start - text['sh_addr'])
            raw = f.read(size)
            bodies[start] = decode(raw, start)
            print(f'FDE {va:x} [{start:x},{start+size:x}) insns={len(bodies[start])}',
                  hashlib.sha256(raw).hexdigest())
            if start == BASE:
                original = raw
    ref = bodies[BASE]
    for k, start in enumerate(CALLERS):
        compare(bodies[start], ref, k)
    for a, target in [(0x2bdd6a8,0x2bdd72e), (0x2bdd748,0x2bdd566),
                      (0x2bdd7d2,0x2bdd8b9), (0x2bdd87a,0x2bdd8b9),
                      (0x2bdd8b7,0x2bdd8c9), (0x2bdd8c4,0x2bdd566)]:
        require(dest(ref[a]) == target, hex(a))
    require(dest(bodies[0x3bfcf60][0x3bfcffd]) == 0x3ee69c0, 'spot indexed')
    for body in bodies.values():
        for a, i in body.items():
            if any(lo <= a < hi for lo, hi in [
                (0x2bdd45e,0x2bdd49b),(0x2bdd5cb,0x2bdd60f),(0x2bdd69e,0x2bdd6b0),(0x2bdd6e4,0x2bdd74d),(0x2bdd7a0,0x2bdd7d8),
                (0x2bdd7fc,0x2bdd826),(0x2bdd85f,0x2bdd87c),(0x2bdd8af,0x2bdd8c9),
                (0x3bfcf69,0x3bfcfb3),(0x3bfcffd,0x3bfd008),
                (0x3ee67cb,0x3ee6809),(0x3ee6a4b,0x3ee6a80)]):
                print(f'{a:x} {i.bytes.hex()} {instruction(i)}')
    corrupt = bytearray(original)
    off = 0x2bdd711 - BASE + 2
    require(corrupt[off] == 0x43, 'cmovae opcode')
    corrupt[off] = 0x47  # cmova: incorrect at head+index == capacity
    mutant = decode(bytes(corrupt), BASE)
    try:
        ring(mutant, 0, 0, 0x24cd450)
    except ValueError as e:
        require(str(e) == 'rank translation', e)
        print('rejected decoded cmovae -> cmova at 0x2bdd711:', e)
    else:
        raise ValueError('mutant survived')
    return ref


def matrix(ref):
    def immediate(a):
        operand = ref[a].operands[-1]
        require(operand.type == cs.CS_OP_IMM, hex(a))
        return operand.imm

    require(instruction(ref[0x2bdd8b9]) == 'mov word ptr [r14], 0x1e', 'collision')
    modes = [2, 0x102, 0, 2, 0xffffffff]
    expected = {}
    for head in range(5):
        # Logical order by rotation, independent of Rust's conditional subtract.
        ordered = modes[head:] + modes[:head]
        for length in range(6):
            for rank in [0, 1, 2, 3, 4, 5, 2**64-1]:
                for status in (0, 1, 2, 255):
                    for hit in range(3):
                        tag = immediate(0x2bdd8b9) if hit else 0
                        if not status & immediate(0x2bdd6f8) and rank < length:
                            equal = ordered[rank] == immediate(0x2bdd72e)
                            tag = immediate(0x2bdd732 if equal else 0x2bdd737)
                        expected[head, length, rank, status, hit] = tag
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '-j2',
                        '--manifest-path', 'src/node115-vault-address/probes/Cargo.toml',
                        '--target-dir', tmp], check=True)
        lib = out / 'debug/libnode115_vault_address_probes.rlib'
        exe = out / 'matrix'
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', P/'matrix.rs',
                        '-L', f'dependency={out}/debug/deps', '--extern',
                        f'node115_vault_address_probes={lib}', '-o', exe], check=True)
        rows = subprocess.check_output([exe])
    for line in rows.splitlines():
        *inputs, result = map(int, line.split())
        require(result == expected.pop(tuple(inputs)), line)
    require(not expected, 'missing cases')
    print('Rust decisions', len(rows.splitlines()), 'mismatches 0 sha256',
          hashlib.sha256(rows).hexdigest())


if __name__ == '__main__':
    matrix(static())
