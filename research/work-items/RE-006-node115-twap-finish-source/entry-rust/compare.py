"""Compare both complete FDEs, including all internal branch destinations."""
import runpy
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs

here = Path(__file__).resolve().parent
c = runpy.run_path(str(here.parent / 'order-insert/edges.py'))
md, digest = c['md'], c['digest']
root = Path(sys.argv[1])


def run(*args):
    return subprocess.check_output(args, text=True)


def section(obj, name):
    with TemporaryDirectory() as tmp:
        out = Path(tmp) / 'out'
        run('objcopy', '-O', 'binary', '-j', name, obj, out)
        return out.read_bytes()


def extract(build):
    (obj, name), = [(o, line.split()[1]) for o in sorted(build.glob('release/deps/*tree*.rcgu.o.rcgu.o'))
                 for line in run('objdump', '-h', o).splitlines()
                 if '.text.' in line and 'tree6insert17' in line]
    records = run('objdump', '-r', '-j', name, obj).split('OFFSET')[1].splitlines()[1:]
    rel = [tuple(line.split()) for line in records if line.strip()]
    aux = [section(obj, v.split('-')[0]) for _, k, v in rel if k == 'R_X86_64_PC32']
    return name, section(obj, name), rel, aux


print(run('rustc', '-Vv'), run('cargo', '-V'), run('objdump', '--version').splitlines()[0])
for file in ('tree.rs', 'main.rs', 'Cargo.toml', 'Cargo.lock'):
    raw = (root / 'src' / file).read_bytes()
    source = here if file.endswith('.rs') else here.parent / 'tree-promotion'
    assert raw == (source / file).read_bytes()
    print(file, digest(raw))
one, two = [extract(root / d) for d in ('a', 'b')]
assert one == two
name, raw, records, aux = one
print(name, len(raw), digest(raw), raw.hex())
print('message and location', aux)
assert aux[0] == c['msg'] and len(aux[1]) == 24 and aux[1] != c['loc']
rust = list(md.disasm(raw, 0))
assert len(raw) == 1354 and sum(i.size for i in rust) == len(raw)
symbols = ['SpecFromIter', 'dying_next', 'binary_search_by', 'BTreeMap', 'insert_mut',
           '_rjem_sdallocx', 'dying_next', 'insert_entry', '.rodata.', '.data.rel.ro.',
           'expect_failed', '_Unwind_Resume', '_Unwind_Resume']
by_offset = {}
for (off, kind, symbol), token in zip(records, symbols, strict=True):
    expected = ('PC32' if token.startswith('.') else
                'GOTPCREL' if token in ('_rjem_sdallocx', 'expect_failed') else 'PLT32')
    assert token in symbol and symbol.endswith('-0x0000000000000004')
    assert kind == 'R_X86_64_'+expected
    by_offset[int(off, 16)] = token
    print(off, kind, symbol)


def compare(target, fields, verbose=False):
    assert len(target) == len(rust) == 301
    ti = {i.address: j for j, i in enumerate(target)}
    ri = {i.address: j for j, i in enumerate(rust)}
    edges = []
    branches = 0
    for j, (t, r) in enumerate(zip(target, rust)):
        assert t.mnemonic == r.mnemonic
        if verbose and t.bytes != r.bytes:
            print(j, hex(t.address), t.bytes.hex(), t.op_str, hex(r.address), r.bytes.hex(), r.op_str)
        field = t.address-target[0].address+t.size-4
        if field in fields:
            pos = r.address+r.size-4
            assert t.bytes[:-4] == r.bytes[:-4] and r.bytes[-4:] == bytes(4)
            edges.append(by_offset[pos])
            if verbose:
                print('binding', by_offset[pos], hex(fields[field]))
        elif t.group(cs.CS_GRP_JUMP):
            assert ti[t.operands[0].imm] == ri[r.operands[0].imm]
            branches += 1
        elif t.mnemonic == 'nop':
            assert r.mnemonic == 'nop'
        elif t.op_str == 'rsp, 0xf8':
            assert r.op_str == 'rsp, 0x108'
        elif '[rsp +' in t.op_str:
            x = t.disp
            delta = 0
            if x >= 0xa8:
                delta = 16
            elif x >= 0x90:
                delta = -112
            elif x >= 0x20 and j < 261:
                delta = 32
            assert r.op_str == t.op_str.replace(hex(x)+']', hex(x+delta)+']')
        else:
            assert t.bytes == r.bytes
    assert edges == symbols
    return branches


for (caller, base, *_), (body, fields) in zip(c['pairs'], c['bodies']):
    target = list(md.disasm(body, base))
    count = compare(target, fields, True)
    print(hex(base), 'raw aligned equality count', sum(x == y for x, y in zip(raw, body)),
          'of', len(body), 'missing', len(body)-len(raw), 'internal jumps', count)
    for j in range(len(target)):
        bad = target.copy()
        bad[j] = next(i for i in target if i.mnemonic != target[j].mnemonic)
        try:
            compare(bad, fields)
        except (AssertionError, KeyError):
            continue
        raise AssertionError(j)
    print('301 mnemonic substitutions rejected')
    for offset, old, new in [(0x3a, 32, 33), (0x1b6, 64, 65), (0x4d5, 2, 3)]:
        changed = bytearray(body)
        assert changed[offset] == old
        changed[offset] = new
        try:
            compare(list(md.disasm(changed, base)), fields)
        except AssertionError:
            print('rejected immediate change', hex(base+offset), old, new)
            continue
        raise AssertionError(offset)
