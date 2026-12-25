"""Run from checkout root. Compare displacements numerically, never edit text."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import unwind_compare_115 as uw


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


root = Path('research/work-items')
prior = root / 'RE-008-node115-vote-quorum-variants'
source = root / 'RE-009-node115-abci-support-count/boundary.rs'
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
check(sha(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'target')
print('node', sha(data), 'boundary.rs', sha(source.read_bytes()))
print(sys.version.split()[0], 'capstone', cs.__version__, 'elftools', elftools.__version__)
image = uw.Image(data)
elf = ELFFile(node.open('rb'))
dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
dis.detail = True


def body(a):
    return image.body(a, image.fdes[a]['end'] - a)


def decode(a):
    code = body(a)
    ins = {i.address: i for i in dis.disasm(code, a)}
    check(sum(i.size for i in ins.values()) == len(code), 'decode')
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            check(i.operands[0].imm in ins, 'branch boundary')
    return ins


def edge(a, site):
    i = decode(a)[site]
    check(i.mnemonic == 'call' and i.bytes[0] == 0xe8, 'call')
    dst = i.operands[0].imm
    check(dst in image.fdes, 'entry')
    print('peer', hex(a), hex(site), i.bytes.hex(), '->', hex(dst))
    return dst


def rip(a, site):
    i = decode(a)[site]
    check(i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP, 'lea')
    return site + i.size + i.disp


def build(token, units):
    (obj, name, sec, size), = [
        (o, n, s, length) for o in units for names, s, pos, length in o.functions()
        for n in names if token in n and pos == 0]
    raw = obj.section(sec)
    check(len(raw) == size, 'single function')
    print(name, size, sha(raw), raw.hex())
    fields = []
    for k, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        no, _, sh, val, _ = obj.syms[idx]
        symbol = obj.text(no) or obj.section_name(sh)
        print('RELA', k, kind, symbol, add)
        fields.append((k, kind, add, symbol, sh, val))
    return obj, raw, fields, obj.frame(sec, 0)


cmd = ['rustc', '+1.95.0']
print(subprocess.check_output(cmd + ['-V'], text=True).strip())
cmd += ['--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes', '--emit=obj',
        '--cfg', 'prune', '-Clto=thin', '-Ccodegen-units=6', '-Cllvm-args=-import-instr-limit=65',
        str(source), '--out-dir']
print(*cmd, '<temp>')
sysroot = subprocess.check_output(cmd[:2] + ["--print", "sysroot"], text=True).strip()
version = subprocess.check_output(cmd[:2] + ["-Vv"], text=True)
rev, = [line.split()[1] for line in version.splitlines() if line.startswith("commit-hash:")]
print("remap sysroot/lib/rustlib/src/rust to /rustc/" + rev)
cmd.insert(-1, f"--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{rev}")
with tempfile.TemporaryDirectory(dir='work') as tmp:
    subprocess.run(cmd + [tmp], check=True)
    units = [uw.Object(p.read_bytes()) for p in sorted(Path(tmp).glob('boundary.boundary.*.rcgu.o'))]
    gate, g, gf, gu = build('4gate17h', units)
    check('btree..map..Iter' in gf[1][3] and '4next17h' in gf[1][3], 'next')
    step, s, sf, su = build(gf[1][3], units)


def hits(raw, fields):
    fixed = set(range(len(raw))) - {k+j for k, *_ in fields for j in range(4)}
    peers = [a for a, f in image.fdes.items() if f['end'] - a == len(raw)]
    out = []
    for a in peers:
        b = body(a)
        if all(b[i] == raw[i] for i in fixed):
            out.append(a)
    print('FDE size', len(raw), 'count', len(peers), 'fixed matches', *map(hex, out))
    return set(out)


copies = hits(g, gf)
abci = edge(0x28a9db0, 0x28a9f99)
slow = edge(0x5373810, 0x53739f9)
check(len(copies) == 3 and {abci, slow} < copies, 'other consumers')
vote, = copies - {abci, slow}
iterator = edge(0x2506ac0, 0x2506b13)
check(iterator in hits(s, sf), 'iterator')
check(not uw.differences(gu, image.frame(vote)), 'gate unwind')
native = image.frame(iterator)
check(uw.differences(su, native) == ['personality'] and
      su['personality'] == uw.TARGET_NAMES[int(native['personality'], 16)], 'next unwind')
print('CIE/CFI equal, mapped iterator personality', su['personality'], 'sites', su['sites'])

# Resolve symbols and data without consulting the tested displacement fields.
rows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']


def anchor(label):
    r, = [r for r in rows if r['id'] == label]
    a = r['start']
    check(r['relocation_qualified'] and sha(body(a)) == r['target_body_sha256'], label)
    print('anchor', label, hex(a), r['label'][:95])
    return a


dyn = elf.get_section_by_name('.dynsym')
rels = list(struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()))
relative = {a: add for a, info, add in rels if info == 8}
memcmp, = [a for a, info, add in rels if info & 0xffffffff == 6 and not add
           and dyn.get_symbol(info >> 32).name == 'memcmp']


def got(label):
    dest = anchor(label)
    slot, = [a for a, v in relative.items() if v == dest]
    return slot


resume_slot, = [r['r_offset'] for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                if r['r_info_type'] == 7 and dyn.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
plt = elf.get_section_by_name('.plt')
resume, = [i.address for i in dis.disasm(plt.data(), plt['sh_addr'])
           if i.bytes[:2] == b'\xff\x25' and i.address+i.size+i.disp == resume_slot]


def read(a, n):
    off, = elf.address_offsets(a, n)
    return data[off:off+n]


def constant(field, n):
    _, _, _, _, sec, pos = field
    value = gate.section(sec)[pos:pos+n]
    ro = elf.get_section_by_name('.rodata')
    check(len(value) == n and ro.data().count(value) == 1, 'unique constant')
    print('constant', value.hex())
    return ro['sh_addr'] + ro.data().index(value)


def location(obj, field, peer, site):
    sec = field[4]
    desc = obj.section(sec)
    zero, n, line, col = struct.unpack('<QQII', desc)
    kind, idx, add = obj.relocations(sec)[0]
    _, _, sh, pos, _ = obj.syms[idx]
    path = obj.section(sh)[pos+add:pos+add+n]
    check(not zero and kind == 1 and len(path) == n, 'Location relocation')
    addr = rip(peer, site)
    check(read(addr, 24) == desc and read(relative[addr], n) == path, 'Location mismatch')
    print('Location', hex(site), '->', hex(addr), desc.hex(), 'R64', path.decode(), line, col)
    return addr


gdest = [memcmp, iterator, constant(gf[2], 8), constant(gf[3], 16),
         location(gate, gf[4], abci, abci+498), got('node115-std-1681da0')]
unwrap = got('node115-std-1680c10')
sdest = [location(step, sf[0], 0x2387900, 0x2387afd), unwrap,
         location(step, sf[2], 0x2387900, 0x2387b0c), unwrap]

caller = 0x28aa050
for site in (0x28b28b9, 0x28b296e):
    check(edge(0x28b1ab0, site) == caller, 'quorum xref')
collector = edge(0x28ad910, 0x28addfe)
check(collector == anchor('node115-borrowed-address-set-22bdfa0'), 'collector')
dying = edge(0x28a9db0, 0x28aa006)
drop = edge(0x28a9db0, 0x28aa02c)
cdest = [collector, got('node115-fp-w6-consensus-4d3e1a0'), dying, collector, vote,
         dying, drop, drop, resume, got('node115-std-1680cab')]
record, = [r for r in json.loads((prior/'records.json').read_text())['records'] if r['start'] == caller]
offset = record['source_offset']
c = (prior/'bodies.bin').read_bytes()[offset:offset+798]
check(sha(c) == record['source_body_sha256'], 'caller baseline')
cf = [(r['offset'], r['type'], r['meaning']['addend'], r['meaning']['symbol'])
      for r in record['relocations']]


def verify(a, raw, fields, destinations, tokens, kinds):
    native = body(a)
    check(len(raw) == len(native), 'extent')
    ins = decode(a)
    operands = {}
    for i in ins.values():
        if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands):
            check(i.size - i.disp_offset == 4, 'final disp32')
            operands[i.address+i.disp_offset-a] = 9 if i.mnemonic in ('call', 'mov') else 2
        if i.mnemonic == 'call' and i.imm_size == 4:
            operands[i.address+i.imm_offset-a] = 4
    check(operands == {k: kind for k, kind, *_ in fields}, 'CFG operand inventory')
    fixed = set(range(len(raw)))
    predicted = {}
    for f, dst, token, expected in zip(fields, destinations, tokens, kinds, strict=True):
        k, kind, add, name = f[:4]
        check(token in name and kind == expected and add == -4 and raw[k:k+4] == bytes(4), 'RELA')
        value = struct.pack('<i', dst + add - (a+k))
        predicted[k] = value
        fixed.difference_update(range(k, k+4))
        print(hex(a), '+', hex(k), kind, token, hex(dst), 'predicted', value.hex(),
              'observed', native[k:k+4].hex())

    def accepts(b):
        return (len(b) == len(raw) and all(b[i] == raw[i] for i in fixed)
                and all(b[k:k+4] == val for k, val in predicted.items()))

    check(accepts(native), 'linked comparison')
    for k in range(len(native)):
        bad = bytearray(native)
        bad[k] ^= 1
        check(not accepts(bad), 'corruption accepted')
    check(not accepts(native[:-1]), 'truncation')
    diff = [i for i in range(len(raw)) if raw[i] != native[i]]
    print(hex(a), sha(native), 'raw', len(raw)-len(diff), '/', len(raw), 'fixed', len(fixed),
          'diff', diff, 'all predicted; rejected', len(raw), 'single-bit flips and truncation')


verify(caller, c, cf, cdest, ['from_iter', 'ext_weigh', 'dying_next', 'from_iter',
       'share_has_quorum', 'dying_next', '4drop', '4drop', '_Unwind_Resume', 'panic_in_cleanup'],
       [4, 9, 4, 4, 4, 4, 4, 4, 4, 9])
verify(vote, g, gf, gdest, ['memcmp', '4next', 'LCPI', 'LCPI', 'data.rel.ro',
       'panic_const_add_overflow'], [9, 4, 2, 2, 2, 9])
verify(iterator, s, sf, sdest, ['data.rel.ro', 'unwrap_failed']*2, [2, 9]*2)

with tempfile.TemporaryDirectory(dir='work') as tmp:
    tests = Path(tmp) / 'tests'
    subprocess.run(cmd[:5] + ['--test', str(source), '-o', tests], check=True)
    result = subprocess.check_output([tests, '--test-threads=1'], text=True)
    print(result.split('; finished in')[0].strip())
