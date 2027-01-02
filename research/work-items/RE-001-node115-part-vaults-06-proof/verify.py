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

if not (__debug__):
    raise AssertionError()
tests = ROOT / 'src/vaults/tests'
image = x.load_image()
digest = hashlib.sha256(image.blob).hexdigest()
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print(digest, 'capstone', capstone.__version__)
caller, helper, slot = 0x366a620, 0x366aca0, 0x64e6a40
if not (image.relative()[slot] == helper):
    raise AssertionError()
print('R_X86_64_RELATIVE', hex(slot), '->', hex(helper))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for start, end in [(caller, 0x366ac91), (helper, 0x366af57)]:
    if not (image.exact_fde(start) == (start, end)):
        raise AssertionError()
    code = image.blob[image.offset(start):image.offset(end)]
    ins = list(md.disasm(code, start))
    if not (sum(i.size for i in ins) == len(code)):
        raise AssertionError()
    boundaries = {i.address for i in ins}
    print('FDE', hex(start), hex(end), len(ins), 'instructions')
    for i in ins:
        if i.address == 0x366a6e6:
            if not (i.bytes[:2] == b"\xff\x15"):
                raise AssertionError()
            if not (i.address + i.size + int.from_bytes(i.bytes[2:], "little", signed=True) == slot):
                raise AssertionError()
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            if not (int(i.op_str, 16) in boundaries):
                raise AssertionError()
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
        if not (self.regs[x.RDI] == base and self.regs[x.RSI] == master):
            raise AssertionError()
        self.regs[x.RAX] = rows if self.present else 0

    def derive(self, machine):
        if not (self.regs[x.RSI] == base and self.regs[x.RCX] == time):
            raise AssertionError()
        if not (self.memory.bytes_at(self.regs[x.RDX], 20) == self.owner):
            raise AssertionError()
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
            if not (self.derived):
                raise AssertionError()
            return 'label'
        tag = m.read(out, 2)
        if not (tag in (0xec, 0xe5, 0xe7)):
            raise AssertionError()
        if not (self.derived == (tag == 0xe7)):
            raise AssertionError()
        if self.derived:
            if not (m.bytes_at(out + 2, 20) == self.child):
                raise AssertionError()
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
if not (rig.read_code(0x366a86b, 1) == b'\x18'):
    raise AssertionError()
if not (bad.case(vectors[0], 10000000, bytes.fromhex(vectors[0]['derived'])) == 'label'):
    raise AssertionError()
if not (lines[23].endswith('\t0xe7\n')):
    raise AssertionError()
print('control 0x366a86b key tail displacement 18 -> 19: 0xe7 -> label')
fixture = tests / 'creation_admission_115.tsv'
if sys.argv[1:] == ['--write']:
    fixture.write_text(''.join(lines))
if not (fixture.read_text() == ''.join(lines)):
    raise AssertionError()
for path in (tests / 'sub_account_derive_address_115.tsv', fixture,
             tests / 'creation_admission_115.rs', tests.parent / 'src/sub_account.rs'):
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path.relative_to(ROOT))
