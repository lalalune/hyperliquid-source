"""Static comparison only. Neither ELF is launched."""
from pathlib import Path
from hashlib import sha256
from importlib.util import spec_from_file_location, module_from_spec
from collections import Counter
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
import capstone as cs

here = Path(__file__).resolve().parent
assert __debug__ and Path.cwd() == here.parents[2]


def packet(name):
    spec = spec_from_file_location(name, here.parent / name / 'verify.py')
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


abi = packet('RE-011-node115-part-bridge-06-proof')
votes = packet('RE-011-node115-bridge-deposit-votes')
image = votes.load_image(expected=abi.SHA)
a = abi.ENTRY
target_pcs = abi.inspect(image)
offset = image.offset(a)
target = image.blob[offset:offset + abi.END - a]
dest = dict(tree=abi.TREE, flat=abi.FLAT, known=abi.REPORT, decide=abi.VOTE)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    path = Path(tmp) / 'deposit.o'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib',
                    '--emit=obj', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Crelocation-model=static', here / 'deposit.rs', '-o', path], check=True)
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        sec = elf.get_section_by_name('.text.deposit')
        sym = elf.get_section_by_name('.symtab')
        body = bytearray(sec.data())
        fn, = sym.get_symbol_by_name('deposit')
        assert elf.get_section(fn['st_shndx']).name == sec.name
        assert fn['st_value'] == 0 and fn['st_size'] == len(body) == 521
        print('unlinked', sha256(body).hexdigest(), 'target', sha256(target).hexdigest())
        edges = []
        for r in elf.get_section_by_name('.rela.text.deposit').iter_relocations():
            name = sym.get_symbol(r['r_info_sym']).name
            off = r['r_offset']
            assert r['r_info_type'] == 4 and r['r_addend'] == -4
            assert body[off-1] == 0xe8
            edges.append(name)
            print(f'PLT32 +{off:#x} {name} -> {dest[name]:#x}')
            struct.pack_into('<i', body, off, dest[name] - a - off - 4)
        assert Counter(edges) == Counter(tree=1, flat=1, known=1, decide=2)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = list(md.disasm(body, a))
pcs = {i.address for i in code}
assert code[-1].address + code[-1].size == a + len(body)
for i in code:
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].imm in pcs
print('placed', sha256(body).hexdigest(), 'equal at same offset',
      sum(x == y for x, y in zip(target, body)), 'of', len(target), 'candidate', len(body))
patches = dict(enumerate(body, a))
seen, rebuilt = set(), set()
results = bytearray()
cases = 0
for tree in [False, True, 'empty']:
    for finished, reported in [(0, 0), (1, 0), (1, 1)]:
        if tree == 'empty' and finished:
            continue
        for amount, block, kind in [(abi.LIMIT, 9, 5), (2**64-1, 8, 0),
                                    (1, 8, 0), (1, 7, 0), (0, 9, 0),
                                    *((abi.LIMIT-1, 2**64-1, k) for k in range(6))]:
            if tree == 'empty' and (kind or block <= 8 or amount >= abi.LIMIT):
                continue
            for fill, marker in [(165, 0), (90, 6)]:
                action = bytearray(range(96))
                struct.pack_into('<QQ', action, 0, amount, block)
                action[64] = kind
                reply = bytearray(reversed(range(96)))
                reply[56] = marker
                row = action + struct.pack('<QBBB', 8, finished, reported, fill) + reply
                expected, t = abi.interpret(image, row, tree)
                actual, s = abi.interpret(image, row, tree, patches)
                assert actual == expected, (cases, expected.hex(), actual.hex())
                seen.update(t)
                rebuilt.update(s)
                results.extend(actual)
                cases += 1
                if not tree and finished and reported and amount == 0 and fill == 165:
                    corrupt = patches.copy()
                    store, = [i for i in code if i.mnemonic == 'mov' and i.op_str.endswith(', 6')]
                    corrupt[store.address + store.size - 1] = 5
                    bad, _ = abi.interpret(image, row, tree, corrupt)
                    assert bad[67] == 5 and expected[67] == 6
                    print('rejected candidate None tag 6 -> 5', bad[67])
assert seen == target_pcs and rebuilt == pcs
print('ABI cases', cases, 'trace+output', sha256(results).hexdigest(),
      'all instruction starts target/probe', len(seen), len(rebuilt))
relative = image.relative()
table = votes.rows(image, relative)
assert table == votes.ORACLE.read_text().splitlines()
assert votes.rows(image, relative, patches) == table
print('votes', len(table)-1, 'both equal oracle', sha256(votes.ORACLE.read_bytes()).hexdigest())
for name, at, old, new, scenario in votes.CONTROLS[:2]:
    assert image.blob[image.offset(at)] == int(old, 16)
    bad = votes.rows(image, relative, {at: int(new, 16)}, {scenario})
    correct = [r for r in table[1:] if r.split('\t')[0] == scenario]
    assert correct and bad[1:] != correct
    print('rejected target', name, scenario)
