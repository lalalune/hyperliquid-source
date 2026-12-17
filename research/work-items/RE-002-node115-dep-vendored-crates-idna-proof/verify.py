"""Static RE-002 comparison. Run with Python 3 from checkout root."""
import json
import re
import struct
from collections import Counter
from hashlib import sha256
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT = b'/home/ubuntu/hl/code_Mainnet/z_vendor/idna/src/'
HOST, ASCII, INNER, AFTER = 0x5d0bf20, 0x2ea25f0, 0x2e9ef80, 0x2ea1990
names = {HOST: 'Host::parse', ASCII: 'to_ascii', INNER: 'process_innermost',
         AFTER: 'after_punycode_decode', 0x2e9eaf0: 'check_label',
         0x2ea34d0: 'encode_into', 0x2ea3bb0: 'decode', 0x2ea4130: 'decode'}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
if not __debug__:
    raise SystemExit('assertions required')


class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.elf = ELFFile(open(path, 'rb'))
        self.text = self.elf.get_section_by_name('.text')
        self.rel = {a: b for a, t, b in struct.iter_unpack(
            '<QQq', self.elf.get_section_by_name('.rela.dyn').data()) if t == 8}
        self.locations = {}
        ro = self.elf.get_section_by_name('.rodata')
        rr = self.elf.get_section_by_name('.data.rel.ro')
        for a, b in self.rel.items():
            if not (rr['sh_addr'] <= a <= rr['sh_addr'] + rr.data_size - 24
                    and ro['sh_addr'] <= b < ro['sh_addr'] + ro.data_size):
                continue
            n, line, col = struct.unpack_from('<QII', self.data, a-rr['sh_addr']+rr['sh_offset']+8)
            if 0 < n < 256:
                i = b-ro['sh_addr']+ro['sh_offset']
                file = self.data[i:i+n]
                if re.search(rb'/idna(?:-1\.[01]\.[03])?/src/(uts46|punycode)\.rs$', file):
                    self.locations[a] = (file.split(b'/')[-1].decode(), line, col)

    def decode(self, start, size):
        off = start-self.text['sh_addr']+self.text['sh_offset']
        ins = {i.address: i for i in md.disasm(self.data[off:off+size], start)}
        assert sum(i.size for i in ins.values()) == size
        return ins


def rip(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return i.address + i.size + op.mem.disp


def calls(image, ins):
    for pc, i in ins.items():
        if i.mnemonic == 'call':
            op = i.operands[0]
            yield pc, op.imm if op.type == X86_OP_IMM else image.rel.get(rip(i))


def reachable(ins):
    todo, seen = [min(ins)], set()
    while todo:
        pc = todo.pop()
        if pc in seen or pc not in ins:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            if min(ins) <= dest <= max(ins):
                assert dest in ins
            todo.append(dest)
        if i.mnemonic not in ('jmp', 'ret', 'ud2', 'int3'):
            todo.append(pc+i.size)
    return seen


def fdes(image):
    out = {}
    with open('work/index/node-115-fde.tsv') as f:
        next(f)
        for row in f:
            start, end, size, section, fde, cie, *_ = row.split()
            a = int(start, 16)
            if a not in names:
                continue
            p, c = int(fde, 16), int(cie, 16)
            # Both CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4, VA == offset.
            assert image.data[{0xca6ed8: 0xca6ee8, 0x103d604: 0x103d61c}[c]] == 0x1b
            back, delta, n = struct.unpack_from('<IiI', image.data, p+4)
            assert p+4-back == c and p+8+delta == a and a+n == int(end, 16)
            assert section == '.text' and n == int(size)
            out[a] = image.decode(a, n)
    assert out.keys() == names.keys()
    return out


def site_refs(image, ins):
    return Counter(image.locations[rip(i)] for i in ins.values() if rip(i) in image.locations)


def show(items):
    return ' '.join(f'{f}:{l}:{c}*{n}' for (f, l, c), n in sorted(items.items()))


node = Image('artifacts/node/115/hl-node')
assert sha256(node.data).hexdigest() == SHA
print('RE-002 #3929 #115', SHA)
assert [m.start() for m in re.finditer(b'z_vendor/idna/', node.data)] == [0x447076, 0x44e785]
for slot, (file, _, _) in node.locations.items():
    assert node.data.startswith(ROOT + file.encode() + b'\0', node.rel[slot])
base = Path('research/work-items')
inventory = json.loads((base/'RE-002-node115-vendor-inventory/inventory.json').read_text())
entry, = [x for x in inventory['vendored'] if x['directory'] == 'idna']
assert entry['version_in_path'] is None and entry['source_files'] == ['src/punycode.rs', 'src/uts46.rs']
facts = json.loads((base/'RE-002-build-provenance/provenance-115.json').read_text())['facts']
fact, = [x for x in facts if x['key'] == 'crate.z_vendor_dir' and x['value']['dir'] == 'idna']
assert fact['value']['version_in_path'] is None
assert fact['evidence']['file_offset'] == '0x447076' and fact['evidence']['occurrences'] == 2
records = Counter(node.locations.values())
print('Location records', records.total(), show(records))
bodies = fdes(node)
edges = {}
for a, ins in bodies.items():
    seen = reachable(ins)
    edges[a] = [(pc, b) for pc, b in calls(node, ins) if b in names]
    assert all(pc in seen for pc, b in edges[a])
    print(hex(a), names[a], 'reachable/decoded', len(seen), len(ins),
          'calls', ' '.join(f'{pc:x}->{b:x}' for pc, b in edges[a]) or '-')
    print('  RIP refs', show(site_refs(node, ins)) or '-')
assert edges[HOST] == [(0x5d0c0c1, ASCII)]
assert (0x2ea26ce, INNER) in edges[ASCII] and (0x2ea3082, 0x2ea34d0) in edges[ASCII]
assert [(pc, b) for pc, b in edges[INNER] if b in (AFTER, 0x2ea3bb0, 0x2ea4130)] == [
    (0x2e9f3b1, 0x2ea3bb0), (0x2e9f488, AFTER), (0x2ea08f1, 0x2ea4130), (0x2ea09de, AFTER)]

host = bodies[HOST]
mask = sum(1 << b for b in set(range(33)) | {127} | set(range(65, 91)) | set(b'%#/:<>?@[\\]^|'))
for pc, reg, half in [(0x5d0c0a6, 'r8', mask & (2**64-1)), (0x5d0c0b0, 'r9', mask >> 64)]:
    i = host[pc]
    assert i.mnemonic == 'movabs' and i.reg_name(i.operands[0].reg) == reg
    assert i.operands[1].imm % 2**64 == half
assert all(host[p].bytes == b'\x6a\x00' for p in (0x5d0c0bd, 0x5d0c0bf))
print('URL mask', hex(mask), 'stack 0 0')
for a, pc, slot in [(HOST, 0x5d0c0c1, 0x64e8aa0), (ASCII, 0x2ea26ce, 0x64e8a98)]:
    assert rip(bodies[a][pc]) == slot
    hits = [node.text['sh_addr'] + m.start() for m in re.finditer(b'\xff[\x15\x25]', node.text.data())
            if node.text['sh_addr'] + m.start() + 6 + struct.unpack_from('<i', m.string, m.start()+2)[0] == slot]
    assert hits == [pc]
    print('ff15/ff25 slot', hex(slot), 'xref', hex(pc), 'relative addend', hex(node.rel[slot]))

for v in ('1.0.3', '1.1.0'):
    ref = Image(f'work/idna-{v}-probe/reference')
    coords = Counter(ref.locations.values())
    print(v, 'matched records', (records & coords).total(), '/', coords.total(),
          'reference only', show(coords-records) or '-')
    assert (coords == records) == (v == '1.0.3')
    syms = ref.elf.get_section_by_name('.symtab')
    funcs = {s.name: s for s in syms.iter_symbols() if s.name.startswith('_ZN4idna')}
    if v == '1.1.0':
        assert (records & coords).total() == 26
    labels = {s['st_value']: name for key, s in funcs.items()
              for name in set(names.values()) | {'to_ascii_from_cow'} if str(len(name))+name+'17h' in key}
    for a in (ASCII, INNER, AFTER, 0x2e9eaf0, 0x2ea34d0):
        label = 'to_ascii_from_cow' if v == '1.1.0' and a == ASCII else names[a]
        sym, = [s for key, s in funcs.items() if label+'17h' in key]
        ins = ref.decode(sym['st_value'], sym['st_size'])
        expected = site_refs(node, bodies[a])
        observed = site_refs(ref, ins)
        print(v, label, 'bytes target/build', sum(i.size for i in bodies[a].values()),
              sym['st_size'], 'refs shared/target/build', (observed & expected).total(),
              expected.total(), observed.total())
        if v == '1.0.3':
            assert observed == expected

            if a in (INNER, ASCII):
                seq = [labels[b] for pc, b in calls(ref, ins) if b in labels]
                print('  reference calls', seq)
                assert seq == [names[b] for pc, b in edges[a]]
            if a in (0x2e9eaf0, 0x2ea34d0):
                def normalize(body):
                    buf = bytearray()
                    for i in body.values():
                        data = bytearray(i.bytes)
                        if rip(i) is not None:
                            assert i.disp_size == 4
                            data[i.disp_offset:i.disp_offset+4] = bytes(4)
                        elif i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
                            assert i.imm_size == 4
                            data[i.imm_offset:i.imm_offset+4] = bytes(4)
                        buf.extend(data)
                    return buf

                left, right = normalize(bodies[a]), normalize(ins)
                assert len(left) == len(right)
                print('  normalized mismatches', sum(x != y for x, y in zip(left, right)))
                assert left == right

# Mutate the actual ELF64 Rela addend in memory and replay the same call resolver.
raw = bytearray(node.elf.get_section_by_name('.rela.dyn').data())
offset = raw.index(struct.pack('<QQq', 0x64e8aa0, 8, ASCII))
raw[offset+16] ^= 1
node.rel = {a: b for a, t, b in struct.iter_unpack('<QQq', raw) if t == 8}
bad = dict(calls(node, host))[0x5d0c0c1]
assert bad == ASCII+1 and bad not in bodies
print('corrupt RELATIVE addend rejected, non-entry', hex(bad))
