"""Static #115 special-value paths and a compiled, synthetic position probe."""
import json
import re
import struct
import subprocess as sp
import tempfile
from hashlib import sha256
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

assert __debug__, "run without -O"
packet = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
digest = sha256(node.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest, 'capstone', capstone.__version__)
print(sp.check_output(['readelf', '--version'], text=True).splitlines()[0])
with node.open('rb') as f:
    elf = ELFFile(f)
    text = elf.get_section_by_name('.text')
    data = elf.get_section_by_name('.rodata')
    code, base = text.data(), text['sh_addr']
    ro, origin = data.data(), data['sh_addr']


def literal(addr, size):
    assert origin <= addr <= origin + len(ro) - size
    return ro[addr-origin:addr-origin+size]


frames = {0x2f06b30: 0x2f06d96, 0x2ec4170: 0x2ec434e, 0x2ebfd30: 0x2ebfeb0,
          0x2edf980: 0x2edfa63, 0x44a61d0: 0x44a6312, 0x1688740: 0x1688774,
          0x167bc20: 0x167c039}
slots = {0x64e5bd8: 0x44a61d0, 0x64e0a78: 0x1688740, 0x64df6e8: 0x141e3a0,
         0x64e13d8: 0x946dcc}
for flag, expected, pattern in [
    ('-wf', frames, r'FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)'),
    ('-rW', slots, r'^([0-9a-f]+)\s+\S+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)')]:
    found = {}
    with sp.Popen(['readelf', flag, node], stdout=sp.PIPE, text=True) as proc:
        for line in proc.stdout:
            m = re.search(pattern, line)
            if m and int(m[1], 16) in expected:
                print(line.strip())
                found[int(m[1], 16)] = int(m[2], 16)
    assert proc.returncode == 0 and found == expected

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
for start, end in frames.items():
    body = code[start-base:end-base]
    decoded = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in decoded.values()) == len(body)
    for i in decoded.values():
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            dest = int(i.op_str, 16)
            if start <= dest < end:
                assert dest in decoded
    ins.update(decoded)


def rip(i):
    return i.address + i.size + i.disp


def show(pc):
    i = ins[pc]
    print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


for pc, dst in {0x2f06c05: 0x2ec4170, 0x2f06cbd: 0x2ec4170, 0x2f06c8f: 0x2ebfd30,
                0x2ec4219: 0x2ec4231, 0x2ec4225: 0x2edf980, 0x2ebfdea: 0x2edf980,
                0x2edf9c9: 0x2ecabd0, 0x1688750: 0x1688762, 0x168876f: 0x167bc20,
                0x167bd50: 0x167bedb, 0x167bd89: 0x167bf86, 0x167bfe7: 0x167eed0}.items():
    assert ins[pc].op_str == hex(dst)
    show(pc)
for pc, dst in [(0x2edf995, 0x64e5bd8), (0x44a61ea, 0x64e0a78),
                (0x44a6207, 0x64df6e8), (0x44a61f6, 0x459898)]:
    assert rip(ins[pc]) == dst
    show(pc)
assert literal(0x459898, 8).hex() == 'c5200000700a0000'
for pc in (0x2f06c02, 0x2f06ca8, 0x2f06c7a, 0x2ec4184, 0x2ec4216, 0x2ec421b, 0x2ec424c,
           0x2edf98c, 0x2edf9b5, 0x2edf9db, 0x44a6220, 0x44a625f,
           0x168874a, 0x1688768, 0x167bc37, 0x167bc5e, 0x167bc62, 0x167bc78,
           0x167bc85, 0x167bc8b, 0x167bc8e, 0x167bcaa, 0x167bcad, 0x167bcb5,
           0x167bcbc, 0x167bcc7, 0x167bccc, 0x167bd44, 0x167bd47, 0x167bd4d, 0x167bd59, 0x167bd60, 0x167bd77, 0x167bd86,
           0x167bee4, 0x167bf09, 0x167bf8f):
    show(pc)

table = rip(ins[0x167bcb5])
targets = [table + x for x in struct.unpack('<5i', literal(table, 20))]
print('dispatch', hex(table), *map(hex, targets))
assert all(pc in ins for pc in targets)
for pc in targets[:2]:
    show(pc)
assert [ins[pc].op_str for pc in targets[:2]] == ['cl, 2', 'cl, 3']
nan, inf, minus = [literal(rip(ins[pc]), n) for pc, n in
                   [(0x167bee4, 3), (0x167bf8f, 3), (0x167bd60, 1)]]
print('literals', nan, inf, minus)
assert not any(literal(slots[0x64e13d8]+c, 1)[0] for c in nan+inf+minus)
exp = ins[0x167bc78].operands[1].imm
frac = ins[0x167bc37].operands[1].imm - 1
sign = 1 << 63
assert (exp | frac) == sign-1 and frac == (1 << 52)-1


def expected(word, predicate):
    if word & exp != exp:
        # Only signed maximum finite and zero are in the finite control set.
        assert word & (sign-1) in (0, exp-1)
        integer = ((1 << 53)-1) << 971 if word & (sign-1) else 0
        return str(-integer if word & sign else integer) + '.0'
    zero = (word & frac) == 0
    assert predicate in ('sete', 'setne')
    index = int(zero if predicate == 'sete' else not zero)
    tag = ins[targets[index]].operands[1].imm
    if tag == 2:
        return nan.decode()
    assert tag == 3
    return ((minus if word & sign else b'') + inf).decode()


test = ins[0x167bc8e]
bad = bytearray(test.bytes)
assert bad.hex() == '410f94c6'
bad[2] ^= 1
mutant, = md.disasm(bad, test.address)
assert mutant.mnemonic == 'setne' and mutant.op_str == test.op_str
print('control', bad.hex(), mutant.mnemonic, mutant.op_str)
words = [s | w for s in (0, sign) for w in
         [0, exp-1, exp, exp | frac, *(exp | (1 << n) for n in range(52))]]
cases = [(x, words[(i+57) % len(words)], words[(i+17) % len(words)], mask)
         for i, x in enumerate(words) for mask in range(4)]
stdin = ''.join(f'{x:016x} {y:016x} {z:016x} {m}\n' for x, y, z, m in cases).encode()


def oracle(predicate):
    return [(expected(x, predicate) if m & 1 else None,
             expected(y, predicate) if m & 2 else None,
             expected(z, predicate)) for x, y, z, m in cases]


correct = oracle(test.mnemonic)
corrupt = oracle(mutant.mnemonic)
src = Path('src/node115-position-integer')
units = {
    'node115_margin_range': Path('src/node115-margin-range/src/lib.rs'),
    'margin_leaf_a': Path('src/node115-margin-range/margin-leaf-a/src/lib.rs'),
    'node115_risk_candidate_scan': Path('src/node115-risk-candidate-scan/lib.rs'),
    'node115_margin_tree_range': Path('src/node115-margin-tree-range/lib.rs'),
    'node115_position_integer': src/'lib.rs',
}
for name in ('selection asset tier_search tier tier_binding margin ratio numeric direct '
             'grouped_scan grouped position_cursor response_batch tree_batch position_input '
             'account_batch account_response clearinghouse_json position_json').split():
    units[name] = src/(name+'.rs')
print('rustc', sp.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
print('input', len(cases), sha256(stdin).hexdigest())
for opt, reject in [('0', False), ('3', False), ('3', True)]:
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        flags = ['rustc', '+1.95.0', '-Copt-level='+opt, '-L', tmp]
        for name, path in units.items():
            if reject and name == 'position_json':
                original = path.read_text()
                assert original.count('match value {') == 1
                path = Path(tmp)/'position_json.rs'
                path.write_text(original.replace('match value {',
                                                 'match value.filter(|v| v.is_finite()) {'))
            dest = Path(tmp)/f'lib{name}.rlib'
            sp.run(flags+['--edition=2021', '--crate-type=rlib', '--crate-name',
                          name, path, '-o', dest], check=True)
            flags.extend(['--extern', f'{name}={dest}'])
        exe = Path(tmp)/'probe'
        sp.run(flags+['--edition=2021', packet/'driver.rs', '-o', exe], check=True)
        result = sp.check_output([exe], input=stdin)
    actual = []
    for line in result.splitlines():
        row = json.loads(line, object_pairs_hook=_strict_object_pairs_269_0204)
        actual.append(tuple(row[k] for k in ('entryPx', 'liquidationPx', 'returnOnEquity')))
    if reject:
        lost = [sum(a[k] != b[k] for a, b in zip(actual, correct, strict=True)) for k in range(3)]
        assert lost == [216, 216, 0]
        print('Rust control: optional finite filter, field mismatches', lost)
        continue
    assert actual == correct
    deltas = [sum(a[k] != b[k] for a, b in zip(actual, corrupt, strict=True)) for k in range(3)]
    assert deltas == [216, 216, 432]
    print('opt', opt, 'rows', len(actual), 'field mismatches 0, mutant', deltas,
          'output', sha256(result).hexdigest())
    if opt == '0':
        for i in (12, 15, 235):
            print(stdin.splitlines()[i].decode(), result.splitlines()[i].decode())
