"""RE-001 #3914. Follow the Hyperliquidity and Range reader operands through the guard default."""
from collections import Counter
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE/'tracker.py'))
F, C, R, uc, require, encoded, sha = (T[k] for k in ('F', 'C', 'R', 'uc', 'require', 'encoded', 'sha'))
E = runpy.run_path(str(HERE/'edges.py'))
import x86_115 as x

BUILDS = {
    'hp': ((0x1826cd0, 0x1a5d780, 0x1eeb790, 0x1f88db0, 0x2685be0,
            0x2fab5b0, 0x3090750, 0x38b0160, 0x47fea80, 0x4a22f10), 374),
    'hpio': ((0x402f2f0, 0x403cd20), 120),
    'hpp': ((0x3090750,), 66),
}
ARCHIVE = HERE/'hyper.json.xz'


def capture(folder, nd, t, build):
    def extract(folder, nd, t, follow=None):
        return F['extract'](folder, nd, t, follow, selection={build: BUILDS[build][0]}, normalize=T['normalize'])

    doc = extract(folder, nd, t)
    edges = E['extract'](folder, doc, nd, t, tracker=dict(T, extract=extract, callee=C['helper']))
    return dict(readers=doc, calls=edges)


def guard(image, a, off, patches=None):
    # Interpret the LEA, call via the relocated slot, complete UTC conversion,
    # quotient computation and period assignment. Stop before the next use.
    m = x.Machine(image, patches)
    m.real = {0x1567990}
    m.memory.statics[0x64e1268] = image.relative()[0x64e1268]
    require(m.memory.statics[0x64e1268] == 0x1567990, 'timestamp slot')
    sp = x.STACK_TOP-0x200
    m.regs = [x.POISON]*16
    m.regs[x.RSP] = sp
    pc = a+off-9
    reg = {2813: x.RCX, 4161: x.RSI}.get(off, x.RAX)
    end = a+off+(34 if off == 4161 else 26)
    literal = millis = bucket = None
    for count in range(1, 90):
        require(a+off-9 <= pc < end or 0x1567990 <= pc < 0x1567a38, 'guard PC')
        ins = x.decode(m.read_code, pc)
        pc = m.step(ins)
        if pc == a+off-2:
            literal = m.regs[x.RDI]
        if pc == a+off+4:
            millis = m.regs[x.RAX]
        if pc == a+off+21:
            bucket = m.regs[x.RDX]
        if pc == end:
            break
    else:
        raise ValueError('guard length')
    require(m.regs[x.RSP] == sp and (literal, millis, bucket, m.regs[reg]) ==
            (0x464984, 31_536_000_000, 10_512_000, 3000), 'guard result')
    if off == 4161:
        require(m.memory.read(sp+0x130, 8) == bucket, 'saved quotient')
    return [hex(a), off, hex(literal), millis, bucket, m.regs[reg], count]


def check(doc, nd, t, image):
    require(doc.keys() == BUILDS.keys() and x.SHA256 == uc.SHA256, 'scope')
    inputs, history = F['candidates'](), F['history']()
    total, old = Counter(), Counter()
    rows = ['start\tbuild\tbytes\tfixed\traw\tdata\tunrecorded\tmethods\tobject']
    guards = ['start\toffset\tliteral\tmillis\tlast_bucket\tbucket_millis\tsteps']
    calls = []
    seen = {}
    for build, (addresses, n) in BUILDS.items():
        record = doc[build]
        readers = record['readers']
        functions, matches = readers['functions'], readers['matches']
        require(readers['target_sha256'] == uc.SHA256 and matches.keys() == set(map(hex, addresses)),
                'reader set')
        require(functions.keys() == {m['key'] for m in matches.values()} and
                all(sha(encoded(r)) == k for k, r in functions.items()), 'functions')
        print(build)
        table = E['check'](nd, t, readers, record['calls'], tracker=T, expected=n)
        if not calls:
            calls.append('build\t'+table.splitlines()[0])
        calls.extend(build+'\t'+line for line in table.splitlines()[1:])
        for va, m in sorted(matches.items()):
            a, f = int(va, 16), functions[m['key']]
            require({b for b, _ in m['sources']} == {build}, 'build')
            stats, data = T['compare'](nd, t, a, f)
            require(history[va].keys() == data.keys() and int(inputs[a]['bytes']) == stats['size'], 'history')
            if build == 'hpp':
                require(seen[a] == (f['code'], data), 'alternate caller')
                continue
            require(a not in seen, 'duplicate count')
            seen[a] = (f['code'], data)
            total.update(stats)
            old.update(history[va].values())
            rows.append('\t'.join(map(str, [va, build, stats['size'], stats['fixed'], stats['raw'], len(data),
                                           inputs[a]['not_recorded'], stats['methods'], m['key']])))
            for i, (off, k, add, d) in enumerate(f['fields']):
                if d[:2] != ['call', 'timestamp_millis']:
                    continue
                require((k, add) == (9, -4) and f['fields'][i-1] ==
                        [off-6, 2, -4, ['bytes', '1b60f6000000000000000000']], 'default date')
                require(f'{va}\t{off}\tindirect\t0x64e1268\t0x1567990\tmatch\t168:match:' in
                        table.splitlines(), 'timestamp code')
                guards.append('\t'.join(map(str, guard(image, a, off))))
    require(len(seen) == 12 and len(guards) == 14, 'distinct readers and defaults')
    print('node #115', uc.SHA256, sha(encoded(doc)))
    print(dict(sorted(total.items())))
    print(dict(sorted(old.items())))
    return ['\n'.join(lines)+'\n' for lines in (rows, guards, calls)]


def controls(image, table):
    for line in table.splitlines()[1:]:
        va, field, *_ = line.split('\t')
        a, off = int(va, 16), int(field)
        at = a+off+(30 if off == 4161 else 22)
        require(image.blob[image.offset(at)] == 0xb8, 'period low byte')
        try:
            guard(image, a, off, {at: 0xb9})
        except ValueError as exc:
            require(str(exc) == 'guard result', 'wrong period rejection')
        else:
            raise ValueError('accepted period 3001')
    print('all 13 default paths reject a one-bit change to the period')


def run(folder=None):
    nd, t, image = R['N'].Node(R['E'].Image()), uc.load_target(), x.load_image()
    raw = lzma.decompress(ARCHIVE.read_bytes())
    if folder is not None:
        require(encoded({b: capture(folder, nd, t, b) for b in BUILDS}) == raw, 'three compilations')
    tables = check(json.loads(raw), nd, t, image)
    for name, table in zip(('hyper', 'guard', 'hyper-edges'), tables, strict=True):
        require(table == (HERE/(name+'.tsv')).read_text(), name)
    controls(image, tables[1])


if __name__ == '__main__':
    run(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
