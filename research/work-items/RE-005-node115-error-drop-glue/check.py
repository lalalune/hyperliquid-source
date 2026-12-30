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


def sh(*a, **k):
    return subprocess.check_output(list(a), text=True, **k)


def relocs(obj, sec):
    rel, cur = [], None
    for l in sh('readelf', '-rW', obj).splitlines():
        if l.startswith('Relocation section'):
            cur = l.split(chr(39))[1]
        elif cur == '.rela' + sec and re.match(r'^[0-9a-f]{16} ', l):
            p = l.split()
            rel.append((int(p[0], 16), p[2], p[4], int(p[-1], 16) if p[-2] == '+' else -int(p[-1], 16)))
    return rel


def secbytes(obj, sec):
    with tempfile.NamedTemporaryFile() as f:
        subprocess.run(['objcopy', '-O', 'binary', '--only-section=' + sec, obj, f.name], check=True)
        return Path(f.name).read_bytes()


def fde_rows(text, lo, hi):
    lines = text.splitlines()
    pat = 'pc=%016x..%016x' % (lo, hi)
    hits = []
    for i, l in enumerate(lines):
        if 'FDE' in l and pat in l:
            rows = []
            for r in lines[i + 1:]:
                if not r.strip():
                    break
                m = re.match(r'^([0-9a-f]{8,}) (.*)', r.strip())
                rows.append('+%x %s' % (int(m.group(1), 16) - lo, ' '.join(m.group(2).split())) if m else ' '.join(r.split()))
            hits.append(rows)
    return hits


def lsda(obj, sym, start):
    sys.path.insert(0, str(ROOT / 'tools'))
    import foundation_lsda_call_site as L
    secs = {x['name']: x for x in L.parse_sections(BLOB)}
    eh, gx = secs['.eh_frame'], secs['.gcc_except_table']
    _, fdes = L.walk_eh_frame(BLOB[eh['offset']:eh['offset'] + eh['size']], eh['va'])
    (fde,) = [f for f in fdes if f['entry'] == start]
    name = '.gcc_except_table.' + sym
    has = name in sh('objdump', '-h', obj)
    if fde['lsda'] is None or fde['lsda']['value'] is None:
        assert not has
        return 'LSDA: none in target or candidate'
    cb = secbytes(obj, name)
    t = L.decode_lsda(BLOB[gx['offset']:gx['offset'] + gx['size']], fde['lsda']['value'], gx['va'])
    c = L.decode_lsda(cb, 0, 0)
    off = fde['lsda']['value'] - gx['va'] + gx['offset']
    tb = BLOB[off:off + len(cb)]
    assert t['call_sites'] == c['call_sites'] and tb == cb and not relocs(obj, name)
    return 'LSDA at %#x: %d call sites equal; whole LSDA %d bytes raw-equal (%s)' % (fde['lsda']['value'], len(t['call_sites']), len(cb), cb.hex())


RECORDS, BODIES = [], bytearray()
RTYPE = {'R_X86_64_PC32': 2, 'R_X86_64_PLT32': 4, 'R_X86_64_GOTPCREL': 9}
EXPECT = {'std..io..error..Error': IO_DROP, 'node115_error_drop..tm..T': T_DROP[0], '_rjem_sdallocx': 0x64df4a0, '_Unwind_Resume': 0x63f0a50}


def prove(obj, sym, lo, hi, frames_t, frames_c, relative):
    sec = '.text.' + sym
    c, t = secbytes(obj, sec), rd(lo, hi - lo)
    rel = relocs(obj, sec)
    mask = {i for r in rel for i in range(r[0], r[0] + 4)}
    raw = [i for i in range(len(t)) if i >= len(c) or t[i] != c[i]]
    bad = [i for i in raw if i not in mask]
    print('== %#x..%#x proof: %d/%d bytes raw-equal; %d relocation fields (%d bytes); outside them %d/%d equal' % (
        lo, hi, len(t) - len(raw), len(t), len(rel), len(mask), len(t) - len(mask) - len(bad), len(t) - len(mask)))
    assert len(c) == len(t) and not bad
    tables = 0
    dests = []
    bases = {r[3] + 4 for r in rel if r[1] == 'R_X86_64_PC32' and r[2].startswith('.rodata.')}
    for off, ty, name, add in rel:
        dest = lo + off + 4 + int.from_bytes(t[off:off + 4], 'little', signed=True)
        if ty == 'R_X86_64_PC32' and name.startswith('.rodata.'):
            base = add + 4
            rrel = {r[0]: r for r in relocs(obj, name)}
            k = 0
            while base + 4 * k in rrel and (k == 0 or base + 4 * k not in bases):
                p, rty, rname, radd = rrel[base + 4 * k]
                assert rty == 'R_X86_64_PC32' and rname == sec
                boff = radd - 4 * k
                tdest = dest + int.from_bytes(rd(dest + 4 * k, 4), 'little', signed=True)
                assert tdest - lo == boff, (hex(dest), k)
                k += 1
            tables += k
            print('  +%#x PC32 jump table %#x: %d entries, every target block offset equal' % (off, dest, k))
            dests.append(dict(offset=off, type=ty, target='%#x' % dest, symbol='jump table (%d entries)' % k))
            continue
        key = [k_ for k_ in EXPECT if k_ in name]
        fn = dest
        if ty == 'R_X86_64_GOTPCREL':
            slot = [int(x.split()[-1], 16) for x in relative if int(x.split()[0], 16) == dest]
            fn = slot[0] if slot else dest
            got = dest
            assert key and got == EXPECT[key[0]], (hex(off), name, hex(got))
            print('  +%#x GOTPCREL %s -> GOT %#x (RELATIVE -> %s)' % (off, key[0], got, hex(fn) if slot else 'none'))
            dests.append(dict(offset=off, type=ty, target='%#x' % got, symbol='GOT slot for ' + key[0]))
        else:
            assert key and dest == EXPECT[key[0]], (hex(off), name, hex(dest))
            print('  +%#x %s %s -> %#x' % (off, ty, key[0], dest))
            dests.append(dict(offset=off, type=ty, target='%#x' % dest, symbol=key[0]))
    ft, fc = fde_rows(frames_t, lo, hi), fde_rows(frames_c, 0, hi - lo)
    assert len(ft) == 1 and ft[0] in fc
    print('  CFI: target FDE %d rows equal to a candidate FDE: %s' % (len(ft[0]), ' | '.join(ft[0])))
    print('  ' + lsda(obj, sym, lo))
    RECORDS.append(dict(start=lo, end=hi, va='%#x' % lo, symbol=sym, source_offset=len(BODIES),
                        source_body_sha256=hashlib.sha256(c).hexdigest(), target_body_sha256=hashlib.sha256(t).hexdigest(),
                        relocations=[dict(offset=o_, width=4, type=RTYPE[ty_], addend=a_) for o_, ty_, _, a_ in rel],
                        destinations=dests, bytes=len(t), raw_equal_bytes=len(t) - len(raw), relocation_bytes=len(mask),
                        non_relocation_bytes=len(t) - len(mask), equal_non_relocation_bytes=len(t) - len(mask),
                        raw_equal=not raw, relocation_qualified=True, raw_difference_offsets=raw,
                        non_relocation_difference_offsets=[]))
    BODIES.extend(c)
    return tables


def build():
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        shutil.copytree(HERE / 'candidate', d / 'p')
        print('rustc', sh('rustc', '+1.95.0', '--version').strip())
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q'], cwd=d / 'p', check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(d / 't'), RUSTFLAGS='--cap-lints=allow'))
        (d / 'x').mkdir()
        subprocess.run(['ar', 'x', str(d / 't/release/libnode115_error_drop.a')], cwd=d / 'x', check=True)
        objs = sorted(str(o) for o in (d / 'x').glob('node115_error_drop-*.node115_error_drop.*.o'))
        found = {}
        for o in objs:
            for l in sh('nm', '--defined-only', o).splitlines():
                m = re.search(r'(_ZN4core3ptr\d+drop_in_place.LT.node115_error_drop\.\.(Error|tm\.\.T).GT.\w+)', l)
                if m:
                    found[m.group(2)] = (o, m.group(1))
        assert set(found) == {'Error', 'tm..T'} and found['Error'][0] == found['tm..T'][0], found
        obj = found['Error'][0]
        frames_t = sh('readelf', '--debug-dump=frames-interp', str(ELF))
        frames_c = sh('readelf', '--debug-dump=frames-interp', obj)
        relative = [l for l in sh('readelf', '-rW', str(ELF)).splitlines() if 'R_X86_64_RELATIVE' in l]
        for key, (lo, hi) in (('Error', ERROR_DROP), ('tm..T', T_DROP)):
            sym = found[key][1]
            compare('%s drop %#x' % (key, lo), rd(lo, hi - lo), secbytes(obj, '.text.' + sym))
            prove(obj, sym, lo, hi, frames_t, frames_c, relative)


def main():
    if hashlib.sha256(BLOB).hexdigest() != SHA:
        raise SystemExit('wrong ELF')
    segs()
    tags = (HERE / 'candidate/src/tags.rs').read_text(encoding="utf-8")
    sys.path.insert(0, str(HERE))
    import gen
    if gen.render() != tags:
        raise SystemExit('candidate/src/tags.rs is stale; run gen.py')
    print('ELF', SHA)
    decode()
    print('== io::Error (tagged-pointer Repr) drop called by value from tags 192/193: %#x' % IO_DROP)
    if '--no-build' in sys.argv:
        return
    build()
    if '--write' in sys.argv:
        import json
        (HERE / 'bodies.bin').write_bytes(bytes(BODIES))
        (HERE / 'records.json').write_text(json.dumps(dict(target=str(ELF.relative_to(ROOT)), sha256=SHA, source='bodies.bin',
                                                           records=RECORDS), indent=1) + chr(10), encoding="utf-8")
    elif (HERE / 'bodies.bin').exists():
        assert (HERE / 'bodies.bin').read_bytes() == bytes(BODIES), 'bodies.bin differs from this build'
        print('bodies.bin equals the rebuilt bodies (%d bytes)' % len(BODIES))


if __name__ == '__main__':
    main()
