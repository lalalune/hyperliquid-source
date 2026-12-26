"""Static #115 admission caller differential, RE-001 #3925."""
import csv
import hashlib
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x

EXPECTED_BEFORE_INTEGRATION_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'R_X86_64_RELATIVE 0x64e6a40 -> 0x366aca0', 'FDE 0x366a620 0x366ac91 333 instructions', '0x366a63a 4981f880969800 cmp r8, 0x989680', '0x366a67b e800c20a01 call 0x4716880', '0x366a6ad 48394110 cmp qword ptr [rcx + 0x10], rax', '0x366a6b1 0f8372010000 jae 0x366a829', '0x366a6e6 ff1554c3e702 call qword ptr [rip + 0x2e7c354]', '0x366a709 3da2010000 cmp eax, 0x1a2', '0x366a70e 0f85af000000 jne 0x366a7c3', '0x366a758 4883f801 cmp rax, 1', '0x366a75c 0f84f6000000 je 0x366a858', '0x366a78f e81c7e8600 call 0x3ed25b0', '0x366a7b0 66c703e700 mov word ptr [rbx], 0xe7', '0x366a858 498b4750 mov rax, qword ptr [r15 + 0x50]', '0x366a85c f30f6f4008 movdqu xmm0, xmmword ptr [rax + 8]', '0x366a861 660f6e4c2440 movd xmm1, dword ptr [rsp + 0x40]', '0x366a867 660f6e5018 movd xmm2, dword ptr [rax + 0x18]', '0x366a86c 660f74442430 pcmpeqb xmm0, xmmword ptr [rsp + 0x30]', '0x366a872 660f74d1 pcmpeqb xmm2, xmm1', '0x366a876 660fdbc2 pand xmm0, xmm2', '0x366a87a 660fd7c0 pmovmskb eax, xmm0', '0x366a87e 3dffff0000 cmp eax, 0xffff', '0x366a883 0f8415ffffff je 0x366a79e', '0x366a895 4883fd65 cmp rbp, 0x65', 'FDE 0x366aca0 0x366af57 147 instructions', '0x366acbd e8bebb0a01 call 0x4716880', '0x366accb 4c8b6010 mov r12, qword ptr [rax + 0x10]', '0x366aef9 66c703a201 mov word ptr [rbx], 0x1a2', '0x366af10 4531e4 xor r12d, r12d', '440 rows 106 distinct caller PCs', 'control 0x366a86b key tail displacement 18 -> 19: 0xe7 -> label', '28beb7e00ed74f5e278c98807f133a58acc06aafbd07984066e672f189f1bfa1 src/vaults/tests/sub_account_derive_address_115.tsv', 'ce147240814004a4192ea9e37de3773400ce6e04a8973342678988c05989b483 src/vaults/tests/creation_admission_115.tsv', 'cf945c4c5b5077d60f4656b01b9e005c9a8cd0433e3a6091bdb5babcb63f58e5 src/vaults/tests/creation_admission_115.rs', '42412e3eed7385440050f91e9637b23779c6276d51cf68392419bd55e3ce2a87 src/vaults/src/sub_account.rs']

def before_integration_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BEFORE_INTEGRATION_LOG_EXACT else 'before-integration.log'

EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'R_X86_64_RELATIVE 0x64e6a40 -> 0x366aca0', 'FDE 0x366a620 0x366ac91 333 instructions', '0x366a63a 4981f880969800 cmp r8, 0x989680', '0x366a67b e800c20a01 call 0x4716880', '0x366a6ad 48394110 cmp qword ptr [rcx + 0x10], rax', '0x366a6b1 0f8372010000 jae 0x366a829', '0x366a6e6 ff1554c3e702 call qword ptr [rip + 0x2e7c354]', '0x366a709 3da2010000 cmp eax, 0x1a2', '0x366a70e 0f85af000000 jne 0x366a7c3', '0x366a758 4883f801 cmp rax, 1', '0x366a75c 0f84f6000000 je 0x366a858', '0x366a78f e81c7e8600 call 0x3ed25b0', '0x366a7b0 66c703e700 mov word ptr [rbx], 0xe7', '0x366a858 498b4750 mov rax, qword ptr [r15 + 0x50]', '0x366a85c f30f6f4008 movdqu xmm0, xmmword ptr [rax + 8]', '0x366a861 660f6e4c2440 movd xmm1, dword ptr [rsp + 0x40]', '0x366a867 660f6e5018 movd xmm2, dword ptr [rax + 0x18]', '0x366a86c 660f74442430 pcmpeqb xmm0, xmmword ptr [rsp + 0x30]', '0x366a872 660f74d1 pcmpeqb xmm2, xmm1', '0x366a876 660fdbc2 pand xmm0, xmm2', '0x366a87a 660fd7c0 pmovmskb eax, xmm0', '0x366a87e 3dffff0000 cmp eax, 0xffff', '0x366a883 0f8415ffffff je 0x366a79e', '0x366a895 4883fd65 cmp rbp, 0x65', 'FDE 0x366aca0 0x366af57 147 instructions', '0x366acbd e8bebb0a01 call 0x4716880', '0x366accb 4c8b6010 mov r12, qword ptr [rax + 0x10]', '0x366aef9 66c703a201 mov word ptr [rbx], 0x1a2', '0x366af10 4531e4 xor r12d, r12d', '440 rows 106 distinct caller PCs', 'control 0x366a86b key tail displacement 18 -> 19: 0xe7 -> label', '28beb7e00ed74f5e278c98807f133a58acc06aafbd07984066e672f189f1bfa1 src/vaults/tests/sub_account_derive_address_115.tsv', 'ce147240814004a4192ea9e37de3773400ce6e04a8973342678988c05989b483 src/vaults/tests/creation_admission_115.tsv', 'cf945c4c5b5077d60f4656b01b9e005c9a8cd0433e3a6091bdb5babcb63f58e5 src/vaults/tests/creation_admission_115.rs', '7c56b265ac4616f7c907802bc944f83eac5f4540e7cc506e9234d88114023c58 src/vaults/src/sub_account.rs']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if before_integration_log_exact_mismatch(open(_exact_dir / 'before-integration.log').read().splitlines()):
    raise AssertionError('before-integration.log exact mismatch')
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


assert __debug__
tests = ROOT / 'src/vaults/tests'
image = x.load_image()
digest = hashlib.sha256(image.blob).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, 'capstone', capstone.__version__)
caller, helper, slot = 0x366a620, 0x366aca0, 0x64e6a40
assert image.relative()[slot] == helper
print('R_X86_64_RELATIVE', hex(slot), '->', hex(helper))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for start, end in [(caller, 0x366ac91), (helper, 0x366af57)]:
    assert image.exact_fde(start) == (start, end)
    code = image.blob[image.offset(start):image.offset(end)]
    ins = list(md.disasm(code, start))
    assert sum(i.size for i in ins) == len(code)
    boundaries = {i.address for i in ins}
    print('FDE', hex(start), hex(end), len(ins), 'instructions')
    for i in ins:
        if i.address == 0x366a6e6:
            assert i.bytes[:2] == b"\xff\x15"
            assert i.address + i.size + int.from_bytes(i.bytes[2:], "little", signed=True) == slot
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            assert int(i.op_str, 16) in boundaries
        if i.address in (0x366a63a, 0x366a67b, 0x366a6ad, 0x366a6b1, 0x366a6e6,
                         0x366a709, 0x366a70e, 0x366a758, 0x366a75c, 0x366a78f,
                         0x366a7b0, 0x366a895, 0x366acbd, 0x366accb, 0x366aef9,
                         0x366af10) or 0x366a858 <= i.address < 0x366a889:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

base = x.HEAP_BASE
out, master, name, time, entries, rows = [base + n * 256 for n in range(1, 7)]


class LabelStage(Exception):
    pass


class Admission(x.Machine):
    def step(self, row):
        if row.va == 0x366a889:
            raise LabelStage
        return super().step(row)

    def lookup(self, machine):
        assert self.regs[x.RDI] == base and self.regs[x.RSI] == master
        self.regs[x.RAX] = rows if self.present else 0

    def derive(self, machine):
        assert self.regs[x.RSI] == base and self.regs[x.RCX] == time
        assert self.memory.bytes_at(self.regs[x.RDX], 20) == self.owner
        self.derived = True
        self.memory.put_bytes(self.regs[x.RDI], b'\xa2\x01' + self.child)

    def case(self, row, volume, key):
        m = self.memory
        m.reset(2048)
        self.present = int(row['present'])
        self.owner = bytes.fromhex(row['master'])
        self.child = bytes.fromhex(row['derived'])
        self.derived = False
        self.calls = {0x4716880: self.lookup}
        self.slots = {helper: self.derive}
        m.statics.update({slot: helper, 0x64f01d8: 0})
        m.put_bytes(master, self.owner)
        m.write(rows + 16, 8, int(row['existing_count']))
        m.write(name, 8, 0)
        m.write(base + 0x58, 8, int(key is not None))
        m.write(base + 0x50, 8, entries)
        if key is not None:
            m.put_bytes(entries + 8, key)
        try:
            self.run(caller, {x.RDI: out, x.RSI: base, x.RDX: master,
                              x.RCX: name, x.R8: volume, x.R9: time})
        except LabelStage:
            assert self.derived
            return 'label'
        tag = m.read(out, 2)
        assert tag in (0xec, 0xe5, 0xe7)
        assert self.derived == (tag == 0xe7)
        if self.derived:
            assert m.bytes_at(out + 2, 20) == self.child
        return hex(tag)


with (tests / 'sub_account_derive_address_115.tsv').open() as f:
    vectors = list(csv.DictReader(f, delimiter='\t'))
rig = Admission(image)
lines = []
for idx in (0, 1, 2, 4, 5):
    row = vectors[idx]
    addr = bytes.fromhex(row['derived'])
    for volume in (9999999, 10000000, 9999999999, 10000000000):
        for flip in range(-2, 20):
            key = bytearray(addr)
            if flip >= 0:
                key[flip] ^= 128
            if flip == -2:
                key = None
            result = rig.case(row, volume, key)
            lines.append(f"{idx}\t{volume}\t{key.hex() if key else '-'}\t{result}\n")
print(len(lines), 'rows', len(rig.seen), 'distinct caller PCs')
bad = Admission(image, {0x366a86b: 0x19})
assert rig.read_code(0x366a86b, 1) == b'\x18'
assert bad.case(vectors[0], 10000000, bytes.fromhex(vectors[0]['derived'])) == 'label'
assert lines[23].endswith('\t0xe7\n')
print('control 0x366a86b key tail displacement 18 -> 19: 0xe7 -> label')
fixture = tests / 'creation_admission_115.tsv'
if sys.argv[1:] == ['--write']:
    fixture.write_text(''.join(lines))
assert fixture.read_text() == ''.join(lines)
for path in (tests / 'sub_account_derive_address_115.tsv', fixture,
             tests / 'creation_admission_115.rs', tests.parent / 'src/sub_account.rs'):
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path.relative_to(ROOT))
