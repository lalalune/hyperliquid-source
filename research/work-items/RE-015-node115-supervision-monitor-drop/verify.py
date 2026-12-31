"""RE-015 (issue 3909): drop glue of the thread_spawn_forever monitor future at 0x15e0270 on node 115.

python3 verify.py build OUT   extract the rebuilt function from a build.sh output directory and
                              write rebuilt.bin and records.json next to this file.
python3 verify.py             recompute records.json from the committed rebuilt.bin and #115.
"""
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

START, SIZE = 0x15e0270, 570
SYMBOL = 'drop_in_place$LT$sched..supervision..monitor$LT$tokio..time..sleep..Sleep$C$tokio..time..sleep..sleep$GT$..$u7b$$u7b$closure$u7d$$u7d$$GT$'
PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX = 2, 4, 9, 41, 42
EXPECTED = {
    'tokio..runtime..Timer': ('direct', 0x15df190),
    'JoinHandle': ('direct', 0x15df8a0),
    'oneshot..Sender': ('direct', 0x15dfc00),
    '_Unwind_Resume': ('direct', 0x63f0a50),
    'pthread_detach': ('got-symbol', 'pthread_detach'),
    'panic_in_cleanup': ('got', 0x1680cab),
    'thread6thread5Inner': ('got', 0x5c98b40),
    'h12c903b30a9df3f7E': ('got', 0x5ce8da0),
    'hf700beae92febaa2E': ('got', 0x5ce86d0),
    'h3fdd6fb142be1f6bE': ('got', 0x5bc2a80),
    'hf8ef27df6598770bE': ('got', 0x15c2d00),
}


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def callee_sizes(out):
    import subprocess
    table = {}
    lines = subprocess.run(['nm', '-S', str(Path(out) / 'watch')], capture_output=True, text=True, check=True).stdout
    for line in lines.splitlines():
        parts = line.split()
        if len(parts) == 4:
            for key in EXPECTED:
                if key.startswith('h') and parts[3].endswith(key):
                    table[key] = int(parts[1], 16)
    return table


def elf_object(blob):
    shoff, = struct.unpack_from('<Q', blob, 0x28)
    shnum, shstrndx = struct.unpack_from('<HH', blob, 0x3c)
    heads = [struct.unpack_from('<IIQQQQIIQQ', blob, shoff + 64 * i) for i in range(shnum)]
    names = heads[shstrndx]
    def string(table, at):
        base = heads[table][4] + at
        return blob[base:blob.index(b'\0', base)].decode()
    secs = [dict(name=string(shstrndx, h[0]), type=h[1], offset=h[4], size=h[5], link=h[6], info=h[7]) for h in heads]
    symtab = next(i for i, s in enumerate(secs) if s['type'] == 2)
    syms = []
    for at in range(secs[symtab]['offset'], secs[symtab]['offset'] + secs[symtab]['size'], 24):
        name, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', blob, at)
        syms.append(dict(name=string(secs[symtab]['link'], name) if name else '', info=info, shndx=shndx, value=value, size=size))
    return secs, syms


def extract(out):
    found = []
    for path in sorted(Path(out).glob('watch.sched.*.rcgu.o')):
        blob = path.read_bytes()
        secs, syms = elf_object(blob)
        for i, sec in enumerate(secs):
            if sec['name'].startswith('.text.') and SYMBOL in sec['name'] and sec['size'] == SIZE:
                code = blob[sec['offset']:sec['offset'] + sec['size']]
                rela = [s for s in secs if s['type'] == 4 and s['info'] == i]
                relocs = []
                for r in rela:
                    for at in range(r['offset'], r['offset'] + r['size'], 24):
                        off, info, addend = struct.unpack_from('<QQq', blob, at)
                        sym = syms[info >> 32]
                        name = sym['name'] or secs[sym['shndx']]['name']
                        relocs.append(dict(offset=off, width=4, kind=info & 0xffffffff, addend=addend,
                                           symbol=name.split('.llvm.')[0]))
                found.append((re.search(r'cgu[.][0-9]+', path.name).group(0), sec['name'][6:].split('.llvm.')[0], code, sorted(relocs, key=lambda x: x['offset'])))
    require(len(found) == 1, 'expected one %d-byte copy, found %d' % (SIZE, len(found)))
    return found[0]


def destinations(im, relocs):
    rel = im.relative()
    globs = {}
    dyn = im.named['.dynsym']
    dstr = im.named['.dynstr']
    for slot, kind, addend, index in im.relocations():
        if kind == 6:
            at = dyn['offset'] + 24 * index
            name, = struct.unpack_from('<I', im.blob, at)
            end = im.blob.index(b'\0', dstr['offset'] + name)
            globs[slot] = im.blob[dstr['offset'] + name:end].decode()
    rows = []
    for r in relocs:
        place = START + r['offset']
        value, = struct.unpack_from('<i', im.blob, im.offset(place))
        dest = place + value - r['addend']
        row = dict(offset=r['offset'], kind=r['kind'], symbol=r['symbol'])
        if r['kind'] in (GOTPCREL, GOTPCRELX, REX_GOTPCRELX):
            row['got'] = '%#x' % dest
            if dest in rel:
                row['resolved'] = '%#x' % rel[dest]
            else:
                require(dest in globs, 'GOT slot %#x has no RELATIVE or GLOB_DAT entry' % dest)
                row['resolved'] = globs[dest]
        else:
            require(r['kind'] in (PC32, PLT32), 'unexpected relocation kind %d' % r['kind'])
            row['resolved'] = '%#x' % dest
        rows.append(row)
    seen = {}
    for row in rows:
        require(seen.setdefault(row['symbol'], row['resolved']) == row['resolved'], 'one symbol, two destinations: ' + row['symbol'])
    require(len(set(seen.values())) == len(seen), 'two symbols share one destination')
    checked = 0
    for row in rows:
        keys = [k for k in EXPECTED if k in row['symbol']]
        require(len(keys) <= 1, 'ambiguous expectation for ' + row['symbol'])
        if keys:
            how, want = EXPECTED[keys[0]]
            got = row['resolved'] if how == 'got-symbol' else int(row['resolved'], 16)
            require(got == want, '%s resolves to %s, expected %s' % (row['symbol'], row['resolved'], want))
            require((how == 'direct') == (row['kind'] in (PC32, PLT32)), 'call form for ' + row['symbol'])
            row['expected'] = keys[0]
            checked += 1
    return rows, checked


def analyze(code=None, relocs=None, unit=None, symbol=None, sizes=None):
    im = load_image(ROOT / 'artifacts/node/115/hl-node')
    require(im.exact_fde(START) == (START, START + SIZE), 'FDE extent')
    if code is None:
        old = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
        code = (HERE / 'rebuilt.bin').read_bytes()
        relocs = [dict(offset=r['offset'], width=4, kind=r['kind'], addend=r['addend'], symbol=r['symbol']) for r in old['source_relocations']]
        unit, symbol = old['codegen_unit'], old['source_symbol']
        sizes = {k: v[0] for k, v in old['callee_sizes'].items()}
    target = bytes(im.blob[im.offset(START):im.offset(START) + SIZE])
    fields = [dict(offset=r['offset'], width=4, kind=r['kind'], addend=r['addend']) for r in relocs]
    result = compare(code, target, fields)
    dests, checked = destinations(im, relocs)
    paired = {}
    for key, source_size in sorted(sizes.items()):
        start, end = im.exact_fde(EXPECTED[key][1])
        paired[key] = [source_size, end - start]
    require(len(paired) == 4, 'callee size table')
    return dict(callee_sizes=paired, target_sha256=SHA256, start='%#x' % START, end='%#x' % (START + SIZE), size=SIZE,
                source_symbol=symbol, codegen_unit=unit, source_body_sha256=digest(code),
                target_body_sha256=digest(target), source_relocations=relocs, relocations=fields,
                comparison=result, destinations=dests, expected_destinations_checked=checked)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'build':
        unit, symbol, code, relocs = extract(sys.argv[2])
        rec = analyze(code, relocs, unit, symbol, callee_sizes(sys.argv[2]))
        (HERE / 'rebuilt.bin').write_bytes(code)
        (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n')
    else:
        rec = analyze()
    c = rec['comparison']
    print('0x15e0270 %d B: raw_equal_bytes %d, relocation_bytes %d, non-relocation equal %d/%d, relocation_qualified %s, raw_equal %s'
          % (c['bytes'], c['raw_equal_bytes'], c['relocation_bytes'], c['equal_non_relocation_bytes'], c['non_relocation_bytes'],
             c['relocation_qualified'], c['raw_equal']))
    print('relocations %d, destinations checked against expectations %d, unit %s' % (len(rec['source_relocations']), rec['expected_destinations_checked'], rec['codegen_unit']))
    for key, (a, b) in rec['callee_sizes'].items():
        print('  callee %s: source %d B, target FDE %d B' % (key, a, b))
    for d in rec['destinations']:
        print('  +%#x kind %d %s -> %s' % (d['offset'], d['kind'], d['symbol'][:100], d['resolved']))
