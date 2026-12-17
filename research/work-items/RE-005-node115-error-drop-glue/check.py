"""Decode the #115 error drop glue 0x36dae30 and compare it with the candidate model.

Static only: the pinned ELF is read as data; the candidate is built offline with cargo +1.95.0 (ThinLTO).
Usage: python3 research/work-items/RE-005-node115-error-drop-glue/check.py [--no-build]
"""
import collections, difflib, hashlib, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ERROR_DROP = (0x36dae30, 0x36db17a)
T_DROP = (0x36dfe60, 0x36dff42)
IO_DROP = 0x36db3e0
NESTED = [('tag 192, u8 tag at +0x8', 0x79bd28, 7), ('tag 352, u8 tag at +0x10', 0x79bc98, 36)]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
BLOB = ELF.read_bytes()
SEGS = []


def segs():
    for l in subprocess.check_output(['readelf', '-lW', str(ELF)], text=True).splitlines():
        p = l.split()
        if p and p[0] == 'LOAD':
            SEGS.append((int(p[2], 16), int(p[4], 16), int(p[1], 16)))


def rd(va, n):
    for v, fs, o in SEGS:
        if v <= va and va + n <= v + fs:
            return BLOB[va - v + o:va - v + o + n]
    raise SystemExit('unmapped %#x' % va)


def ins(a):
    return next(MD.disasm(rd(a, 16), a))


def dest(tag, a):
    eax = flags = tab = None
    while True:
        i = ins(a)
        m, o, n = i.mnemonic, i.op_str, a + i.size
        if m == 'movzx' and o == 'eax, word ptr [rdi]':
            eax = tag
        elif eax is None:
            pass
        elif m == 'cmp' and o.startswith('eax, '):
            flags = (eax, int(o.split(', ')[1], 16))
        elif m == 'add' and o.startswith('eax, '):
            eax = (eax + int(o.split(', ')[1], 16)) & 0xffffffff
        elif m in ('jg', 'ja', 'je', 'jne', 'jb'):
            x, y = flags
            sx = x - (1 << 32) if x >> 31 else x
            if {'jg': sx > y, 'ja': x > y, 'jb': x < y, 'je': x == y, 'jne': x != y}[m]:
                a = int(o, 16)
                continue
        elif m == 'jmp' and o.startswith('0x'):
            a = int(o, 16)
            continue
        elif m == 'lea' and 'rip' in o:
            d = int(re.search(r'rip ([+-]) (0x[0-9a-f]+)', o).group(2), 16)
            tab = n + d if '+ 0x' in o else n - d
        elif m in ('movsxd',) or (m == 'add' and o == 'rax, rcx'):
            pass
        elif m == 'jmp' and o == 'rax':
            return tab + int.from_bytes(rd(tab + 4 * eax, 4), 'little', signed=True)
        else:
            return a
        a = n


def ranges(ts):
    out, s, p = [], ts[0], ts[0]
    for t in ts[1:] + [None]:
        if t is None or t != p + 1:
            out.append(str(s) if s == p else '%d-%d' % (s, p))
            s = t
        p = t
    return ','.join(out)


def decode():
    g = collections.defaultdict(list)
    for t in range(419):
        g[dest(t, ERROR_DROP[0])].append(t)
    print('== outer u16 tag at +0x0: destination block -> tags (0..418 inclusive; 418 = first out-of-range value)')
    for d, ts in sorted(g.items()):
        print('  %#x %3d %s' % (d, len(ts), ranges(ts)))
    for name, tab, n in NESTED:
        g = collections.defaultdict(list)
        for i in range(n):
            g[tab + int.from_bytes(rd(tab + 4 * i, 4), 'little', signed=True)].append(i)
        print('== %s: jump table %#x (%d entries), out-of-range -> default' % (name, tab, n))
        for d, ts in sorted(g.items()):
            print('  %#x %s' % (d, ranges(ts)))
    i = ins(T_DROP[0] + 0xe)
    mask = int(i.op_str.split(', ')[1], 16)
    print('== T drop %#x: u64 tag, cmp 0x24 then bt %s; tags without drop: %s; dropping: %s; >0x24 Box<dyn>' % (
        T_DROP[0], i.op_str.split(', ')[1], ranges([b for b in range(37) if mask >> b & 1]),
        ranges([b for b in range(37) if not mask >> b & 1])))


def norm(b, base):
    out = []
    for i in MD.disasm(b, base):
        o = i.op_str
        if i.mnemonic.startswith('j') and o.startswith('0x'):
            o = '+%x' % (int(o, 16) - base)
        elif i.mnemonic == 'call' and o.startswith('0x'):
            o = 'REL'
        o = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip', o)
        out.append((i.address - base, i.mnemonic + ' ' + o))
    return out


def compare(label, target, cand):
    a, b = norm(target, 0), norm(cand, 0)
    sm = difflib.SequenceMatcher(None, [x[1] for x in a], [x[1] for x in b], autojunk=False)
    eq = sum(bl.size for bl in sm.get_matching_blocks())
    mj = lambda xs: [re.sub(r'^(j\w+) \+[0-9a-f]+$', r'\1 J', x[1]) for x in xs]
    eqj = sum(bl.size for bl in difflib.SequenceMatcher(None, mj(a), mj(b), autojunk=False).get_matching_blocks())
    print('== %s: target %d B / %d ins, candidate %d B / %d ins, equal normalized ins: %d with relative jump targets, %d with jump targets masked' % (
        label, len(target), len(a), len(cand), len(b), eq, eqj))
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op != 'equal':
            print('  %s T %s' % (op, '; '.join('%x %s' % x for x in a[i1:i2])))
            print('  %s C %s' % (' ' * len(op), '; '.join('%x %s' % x for x in b[j1:j2])))


def section(obj, pat):
    out = subprocess.check_output(['readelf', '-SW', obj], text=True)
    names = [m.group(1) for m in re.finditer(r'\]\s+(\.text\.\S+)', out) if re.search(pat, m.group(1))]
    if len(names) != 1:
        raise SystemExit('expected one section for %s, got %r' % (pat, names))
    with tempfile.NamedTemporaryFile() as f:
        subprocess.run(['objcopy', '-O', 'binary', '--only-section=' + names[0], obj, f.name], check=True)
        return Path(f.name).read_bytes()


def build():
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        shutil.copytree(HERE / 'candidate', d / 'p')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q'], cwd=d / 'p', check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(d / 't'), RUSTFLAGS='--cap-lints=allow'))
        (d / 'x').mkdir()
        subprocess.run(['ar', 'x', str(d / 't/release/libnode115_error_drop.a')], cwd=d / 'x', check=True)
        objs = [str(o) for o in (d / 'x').glob('node115_error_drop-*.node115_error_drop.*.o')]
        obj = [o for o in objs if 'drop_in_place$LT$node115_error_drop..Error' in subprocess.check_output(['nm', o], text=True)]
        if len(obj) != 1:
            raise SystemExit('drop glue object not found: %r' % obj)
        e = section(obj[0], r'drop_in_place\$LT\$node115_error_drop\.\.Error\$GT')
        t = section(obj[0], r'drop_in_place\$LT\$node115_error_drop\.\.tm\.\.T\$GT')
        return e, t


def main():
    if hashlib.sha256(BLOB).hexdigest() != SHA:
        raise SystemExit('wrong ELF')
    segs()
    tags = (HERE / 'candidate/src/tags.rs').read_text()
    sys.path.insert(0, str(HERE))
    import gen
    if gen.render() != tags:
        raise SystemExit('candidate/src/tags.rs is stale; run gen.py')
    print('ELF', SHA)
    decode()
    print('== io::Error (tagged-pointer Repr) drop called by value from tags 192/193: %#x' % IO_DROP)
    if '--no-build' in sys.argv:
        return
    e, t = build()
    compare('Error drop 0x36dae30', rd(ERROR_DROP[0], ERROR_DROP[1] - ERROR_DROP[0]), e)
    compare('T drop 0x36dfe60', rd(T_DROP[0], T_DROP[1] - T_DROP[0]), t)


if __name__ == '__main__':
    main()
