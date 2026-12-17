"""Full section comparisons, no execution of the target."""
from pathlib import Path
import sys
import struct
import re
import subprocess
import tempfile
from hashlib import sha256

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'duration-owners'))
from replay import code, text, bounds, decode, validate

assert __debug__
tree, flat = 0x35bf930, 0x45511c0
calls = {tree: [(0x3902270, 0x3902299), (0x3cc83c0, 0x3cc869f)],
         flat: [(0x3cc83c0, 0x3cc850e), (0x3ce7650, 0x3ce769e)]}


def build(split):
    out = {}
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        args = ['rustc', '--edition=2021', '--crate-type=lib', '-O',
                '-Cllvm-args=-inline-threshold=100', '--emit=obj', str(here/'search.rs')]
        args += ['-Ccodegen-units=16', '--out-dir', tmp] if split else ['-o', tmp+'/one.o']
        subprocess.run(args, check=True)
        for obj in sorted(Path(tmp).glob('*.o')):
            for row in subprocess.check_output(['objdump','-h',obj], text=True).splitlines():
                f = row.split()
                if not f or not f[0].isdigit() or not f[1].startswith('.text.'):
                    continue
                if '11search_tree17' in f[1]:
                    va = tree
                elif ('16binary_search_by17' if split else '4flat17') in f[1]:
                    va = flat
                else:
                    continue
                n, pos = int(f[2],16), int(f[5],16)
                body = obj.read_bytes()[pos:pos+n]
                rel = subprocess.check_output(['objdump','-r','-j',f[1],obj],text=True)
                assert 'R_X86_64' not in rel and len(body) == n
                print('split' if split else 'single', obj.name, f[1], hex(pos), n, sha256(body).hexdigest())
                assert out.setdefault(va, body) == body
    assert out.keys() == calls.keys()
    return out


def show(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())


for tool in ('rustc','objdump'):
    print(subprocess.check_output([tool,'--version'],text=True).splitlines()[0])
print('search.rs', sha256((here/'search.rs').read_bytes()).hexdigest())
single = build(False)
first = build(True)
assert first == build(True)
hits = {tree: [], flat: []}
for m in re.finditer(b'[\xe8\xe9]', code[:-4]):
    site = text['address']+m.start()
    dst = site+5+struct.unpack_from('<i',code,m.start()+1)[0]
    if dst in hits:
        hits[dst].append(site)
for dst, edges in calls.items():
    assert hits[dst] == [site for _,site in edges]
    for start, site in edges:
        ins = decode(start)
        validate(ins, dst, [site-start])
        for i in ins:
            if site-32 <= i.address <= site+20:
                show(i)
    ins = decode(dst)
    raw = b''.join(i.bytes for i in ins)
    for i in ins:
        show(i)
        if i.mnemonic.startswith('j'):
            assert i.operands[0].imm in {j.address for j in ins}
        assert i.mnemonic != 'call' and 'rip' not in i.op_str
    print('single', single[dst].hex())
    print('split', first[dst].hex())
    assert first[dst] == raw and single[dst] != raw
    if dst == tree:
        assert len(single[dst]) == len(raw)
        print('single mismatches',sum(a != b for a,b in zip(single[dst],raw)))
    else:
        assert len(single[dst]) != len(raw)
    for i in ins:
        bad = bytearray(raw)
        bad[i.address-dst] ^= 1
        assert bad != first[dst]
    assert raw[:-1] != first[dst]
    print('PASS',hex(dst),hex(bounds[dst]),len(raw),'exact, rejected flips',len(ins),'and truncation')
owner = decode(0x366f900)
validate(owner,0x3cc83c0,[0x210])
validate(owner,0x3f15c10,[0x218])
for i in owner:
    if 0x366faf2 <= i.address <= 0x366fb40:
        show(i)
