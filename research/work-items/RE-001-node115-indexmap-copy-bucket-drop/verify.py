'''Rebuild and compare the node #115 functions listed in specs.json (issue 3920).

python3 verify.py            check the committed bodies, relocation fields and controls
python3 verify.py --rebuild  also compile the probes and require the same bodies
python3 verify.py --write    compile and write bodies.bin and records.json
'''
import argparse, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
import elf_index as ei

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()


def sections(b):
    shoff = struct.unpack_from('<Q', b, 0x28)[0]
    size, count, names = struct.unpack_from('<HHH', b, 0x3A)
    base = struct.unpack_from('<Q', b, shoff + names * size + 24)[0]
    rows = []
    for i in range(count):
        name, kind, _f, addr, off, length, link, info = struct.unpack_from('<IIQQQQII', b, shoff + i * size)
        rows.append((b[base + name:b.index(0, base + name)].decode(), kind, addr, off, length, link, info))
    return rows


def functions(b):
    secs = sections(b)
    tab = next(s for s in secs if s[0] == '.symtab')
    strs = secs[tab[5]][3]
    syms = []
    for p in range(tab[3], tab[3] + tab[4], 24):
        n, info, _o, shndx, value, size = struct.unpack_from('<IBBHQQ', b, p)
        syms.append((b[strs + n:b.index(0, strs + n)].decode('ascii', 'replace'), info & 15, shndx, value, size))
    rela = {s[6]: [struct.unpack_from('<QQq', b, p) for p in range(s[3], s[3] + s[4], 24)] for s in secs if s[1] == 4}
    out = {}
    for name, kind, shndx, value, size in syms:
        if kind != 2 or not size or shndx >= len(secs):
            continue
        start = secs[shndx][3] + value
        rows = []
        for off, info, add in rela.get(shndx, []):
            if value <= off < value + size:
                ref = syms[info >> 32]
                row = {'offset': off - value, 'width': 4, 'type': info & 0xFFFFFFFF, 'addend': add,
                       'symbol': ref[0] or (secs[ref[2]][0] if ref[2] < len(secs) else '')}
                if ref[2] < len(secs) and secs[ref[2]][0].startswith('.rodata') and ref[2] in rela:
                    row['relocated_table'] = True
                elif ref[2] < len(secs) and secs[ref[2]][0].startswith('.rodata'):
                    at, sec = ref[3] + add + 4, secs[ref[2]]
                    row['literal'] = b[sec[3] + at:sec[3] + (ref[3] + ref[4] if ref[4] else sec[4])].hex()
                rows.append(row)
        out[name] = (b[start:start + size], sorted(rows, key=lambda r: r['offset']))
    return out


class Target:
    def __init__(self):
        self.b = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        assert sha(self.b) == SHA, 'target digest'
        self.secs = sections(self.b)
        secs, rows = ei.unwind_index(self.b)
        eh = next(s for s in secs if s['name'] == '.eh_frame')
        self.fde = {}
        for r in rows:
            at = eh['offset'] + r['fde'] - eh['address']
            self.fde[r['start']] = r['start'] + struct.unpack_from('<I', self.b, at + 12)[0]
        self.rel = {}
        for s in self.secs:
            if s[1] == 4:
                for p in range(s[3], s[3] + s[4], 24):
                    a, i, add = struct.unpack_from('<QQq', self.b, p)
                    if i & 0xFFFFFFFF == 8:
                        self.rel[a] = add

    def read(self, start, end):
        s = next(s for s in self.secs if s[1] != 8 and s[2] and s[2] <= start < s[2] + s[4])
        return self.b[s[3] + start - s[2]:s[3] + end - s[2]]


def operands(t, spec, rels):
    '''Where each relocation field of the target body points (decoded, not predicted).'''
    body = t.read(spec['start'], spec['end'])
    out = []
    for r in rels:
        disp = struct.unpack_from('<i', body, r['offset'])[0]
        dest = spec['start'] + r['offset'] - r['addend'] + disp
        row = {'offset': r['offset'], 'probe_symbol': r['symbol'], 'target': hex(dest)}
        if r.get('literal'):
            lit = bytes.fromhex(r['literal'])
            assert t.read(dest, dest + len(lit)) == lit, (spec['id'], r['offset'], lit)
            row['literal_bytes'] = len(lit)
            row['literal_sha256'] = sha(lit)
        if dest in t.rel:
            row['slot_value'] = hex(t.rel[dest])
        code = t.rel.get(dest, dest)
        if code in t.fde:
            row['bytes'] = t.fde[code] - code
        out.append(row)
    return out


def stage(probe, td, patches, controls):
    """Copy the harness named in probe/base.json, make its path patches absolute and apply its disclosed edits."""
    base = json.loads((HERE / probe / 'base.json').read_text())
    src = ROOT / base['copy']
    dest = Path(td) / 'probe'
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns('target'))
    toml = dest / 'Cargo.toml'
    text = toml.read_text()
    for rel in sorted(set(re.findall(r'path = "([^"]+)"', text))):
        if not rel.startswith('/') and '..' in rel:
            text = text.replace('"' + rel + '"', '"' + str((src / rel).resolve()) + '"')
    toml.write_text(text)
    for file, anchor, insert in base['edits']:
        path = dest / file
        body = path.read_text()
        assert body.count(anchor) == 1, (file, anchor)
        path.write_text(body.replace(anchor, insert + anchor))
    return dest


def build(probe, flags='', patches=(), controls=True):
    with tempfile.TemporaryDirectory() as td:
        staged = (HERE / probe / 'base.json').exists()
        where = stage(probe, td, patches, controls) if staged else HERE / probe
        env = dict(os.environ, CARGO_TARGET_DIR=td, RUSTFLAGS=('-C save-temps ' + flags).strip())
        subprocess.check_call(['cargo', '+1.95.0', 'build', '--release', '--locked', '--quiet'],
                              cwd=where, env=env)
        found = []
        for obj in sorted((Path(td) / 'release/deps').glob('*.rcgu.o')):
            b = obj.read_bytes()
            if b[:4] == bytes([127]) + b'ELF':
                found += [(n, *v) for n, v in functions(b).items()]
        return found


def callee_sizes_agree(t, spec, rels, sizes):
    '''Every call field whose probe symbol is a compiled function must land on a target FDE of the same size.'''
    for o in operands(t, spec, rels):
        name = o['probe_symbol'].removeprefix('.text.')
        if name in sizes and o.get('bytes') not in (None, sizes[name]):
            return False
    return True


def pick(found, spec, target, t=None):
    hits = {(body, tuple((r['offset'], r.get('literal') or ('anon' if 'anon.' in r['symbol'] else r['symbol'])) for r in rels)): (name, body, rels) for name, body, rels in found
            if spec['symbol'] in name and len(body) == len(target)
            and bp.compare(body, target, rels)['relocation_qualified']}
    if len(hits) > 1 and t is not None:
        sizes = {}
        for name, body, _r in found:
            sizes.setdefault(name, len(body))
        same = {k: v for k, v in hits.items() if callee_sizes_agree(t, spec, v[2], sizes)}
        hits = same or hits
    if len(hits) > 1 and len({v[1] for v in hits.values()}) == 1:
        hits = dict([min(hits.items(), key=lambda kv: kv[1][0])])
    if len(hits) != 1:
        near = sorted({(n, len(b)) for n, b, _r in found if spec['symbol'] in n})
        raise AssertionError(f'{spec["id"]}: {len(hits)} qualified bodies; candidates {near}')
    return next(iter(hits.values()))


EXPECTED_SPECS_EXACT = {'windows': [{'id': 'node115-fp-indexmap-copy232-drop-4e4f120', 'start': '0x4e4f120', 'end': '0x4e4f1de', 'probe': 'probe', 'symbol': 'IndexMap$LT$u64$C$alt_trading_json_w2..Row232$GT$'}], 'negatives': [['probe', '-C overflow-checks=off']]}

def specs_exact_mismatch(value):
    return None if value == EXPECTED_SPECS_EXACT else 'specs.json'

EXPECTED_OFFLINE_EXACT = ['cwd research/work-items/RE-001-node115-indexmap-copy-bucket-drop', '$ python3 verify.py', '0x4e4f120..0x4e4f1de 190 B: 162 raw equal, 28 relocation, 162 single-byte changes rejected', 'PASS 1 windows, 190 B, 162 raw equal, 28 relocation', 'exit 0', '', '$ python3 verify.py --rebuild', 'rebuild reproduces bodies.bin and the relocation lists', 'control -C overflow-checks=off: 0x4e4f120 lengths [89] against 190, not qualified', '0x4e4f120..0x4e4f1de 190 B: 162 raw equal, 28 relocation, 162 single-byte changes rejected', 'PASS 1 windows, 190 B, 162 raw equal, 28 relocation', 'warning: struct `MarkerWriteError` is never constructed', '   --> REPO/src/node115-db/vendor/rmp-0.8.14/src/decode/mod.rs:173:8', '    |', '173 | struct MarkerWriteError<E: RmpReadErr>(E);', '    |        ^^^^^^^^^^^^^^^^', '    |', '    = note: `#[warn(dead_code)]` (part of `#[warn(unused)]`) on by default', '', 'warning: unused imports: `AbstractionCounters` and `CumFunding`', ' --> l/src/book.rs:3:12', '  |', '3 | use exch::{AbstractionCounters, CloidTracker, CumFunding, Date, Position, RawVlm, ScaledVlm, SeqMap, FastSeqMap, UserBalance, UserFee...', '  |            ^^^^^^^^^^^^^^^^^^^                ^^^^^^^^^^', '  |', '  = note: `#[warn(unused_imports)]` (part of `#[warn(unused)]`) on by default', '', 'warning: unused import: `std::num::NonZeroU64`', ' --> l/src/book.rs:5:5', '  |', '5 | use std::num::NonZeroU64;', '  |     ^^^^^^^^^^^^^^^^^^^^', '', 'warning: unexpected `cfg` condition value: `mipsel`', '  --> REPO/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs:48:5', '   |', '48 |     target_arch = "mipsel",', '   |     ^^^^^^^^^^^^^^--------', '   |                   |', '   |                   help: there is a expected value with a similar name: `"mips64"`', '   |', '   = note: expected values for `target_arch` are: `aarch64`, `amdgpu`, `arm`, `arm64ec`, `avr`, `bpf`, `csky`, `hexagon`, `loongarch32`, `loongarch64`, `m68k`, `mips`, `mips32r6`, `mips64`, `mips64r6`, `msp430`, `nvptx64`, `powerpc`, `powerpc64`, `riscv32`, `riscv64`, `s390x`, `sparc`, `sparc64`, `wasm32`, `wasm64`, `x86`, `x86_64`, and `xtensa`', '   = note: see <https://doc.rust-lang.org/nightly/rustc/check-cfg/cargo-specifics.html> for more information about checking conditional configuration', '   = note: `#[warn(unexpected_cfgs)]` on by default', '', 'warning: unexpected `cfg` condition value: `powerpc64le`', '  --> REPO/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs:57:5', '   |', '57 |     target_arch = "powerpc64le",', '   |     ^^^^^^^^^^^^^^-------------', '   |                   |', '   |                   help: there is a expected value with a similar name: `"powerpc64"`', '   |', '   = note: expected values for `target_arch` are: `aarch64`, `amdgpu`, `arm`, `arm64ec`, `avr`, `bpf`, `csky`, `hexagon`, `loongarch32`, `loongarch64`, `m68k`, `mips`, `mips32r6`, `mips64`, `mips64r6`, `msp430`, `nvptx64`, `powerpc`, `powerpc64`, `riscv32`, `riscv64`, `s390x`, `sparc`, `sparc64`, `wasm32`, `wasm64`, `x86`, `x86_64`, and `xtensa`', '   = note: see <https://doc.rust-lang.org/nightly/rustc/check-cfg/cargo-specifics.html> for more information about checking conditional configuration', '', 'warning: struct `MarkerWriteError` is never constructed', '   --> REPO/src/node115-db/vendor/rmp-0.8.14/src/decode/mod.rs:173:8', '    |', '173 | struct MarkerWriteError<E: RmpReadErr>(E);', '    |        ^^^^^^^^^^^^^^^^', '    |', '    = note: `#[warn(dead_code)]` (part of `#[warn(unused)]`) on by default', '', 'warning: unused imports: `AbstractionCounters` and `CumFunding`', ' --> l/src/book.rs:3:12', '  |', '3 | use exch::{AbstractionCounters, CloidTracker, CumFunding, Date, Position, RawVlm, ScaledVlm, SeqMap, FastSeqMap, UserBalance, UserFee...', '  |            ^^^^^^^^^^^^^^^^^^^                ^^^^^^^^^^', '  |', '  = note: `#[warn(unused_imports)]` (part of `#[warn(unused)]`) on by default', '', 'warning: unused import: `std::num::NonZeroU64`', ' --> l/src/book.rs:5:5', '  |', '5 | use std::num::NonZeroU64;', '  |     ^^^^^^^^^^^^^^^^^^^^', '', 'warning: unexpected `cfg` condition value: `mipsel`', '  --> REPO/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs:48:5', '   |', '48 |     target_arch = "mipsel",', '   |     ^^^^^^^^^^^^^^--------', '   |                   |', '   |                   help: there is a expected value with a similar name: `"mips64"`', '   |', '   = note: expected values for `target_arch` are: `aarch64`, `amdgpu`, `arm`, `arm64ec`, `avr`, `bpf`, `csky`, `hexagon`, `loongarch32`, `loongarch64`, `m68k`, `mips`, `mips32r6`, `mips64`, `mips64r6`, `msp430`, `nvptx64`, `powerpc`, `powerpc64`, `riscv32`, `riscv64`, `s390x`, `sparc`, `sparc64`, `wasm32`, `wasm64`, `x86`, `x86_64`, and `xtensa`', '   = note: see <https://doc.rust-lang.org/nightly/rustc/check-cfg/cargo-specifics.html> for more information about checking conditional configuration', '   = note: `#[warn(unexpected_cfgs)]` on by default', '', 'warning: unexpected `cfg` condition value: `powerpc64le`', '  --> REPO/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs:57:5', '   |', '57 |     target_arch = "powerpc64le",', '   |     ^^^^^^^^^^^^^^-------------', '   |                   |', '   |                   help: there is a expected value with a similar name: `"powerpc64"`', '   |', '   = note: expected values for `target_arch` are: `aarch64`, `amdgpu`, `arm`, `arm64ec`, `avr`, `bpf`, `csky`, `hexagon`, `loongarch32`, `loongarch64`, `m68k`, `mips`, `mips32r6`, `mips64`, `mips64r6`, `msp430`, `nvptx64`, `powerpc`, `powerpc64`, `riscv32`, `riscv64`, `s390x`, `sparc`, `sparc64`, `wasm32`, `wasm64`, `x86`, `x86_64`, and `xtensa`', '   = note: see <https://doc.rust-lang.org/nightly/rustc/check-cfg/cargo-specifics.html> for more information about checking conditional configuration', '', 'exit 0']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if specs_exact_mismatch(__import__('json').loads((_packet / 'specs.json').read_text())):
        raise SystemExit('specs.json exact mismatch')
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

def main():
    _exact_packet_check()
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    t = Target()
    specs = json.loads((HERE / 'specs.json').read_text())
    for s in specs['windows']:
        s['start'], s['end'] = int(s['start'], 16), int(s['end'], 16)
    if args.write or args.rebuild:
        patches = specs.get('patches', [])
        objs = {p: build(p, patches=patches) for p in sorted({s['probe'] for s in specs['windows']})}
        blob, rows = b'', []
        for s in specs['windows']:
            target = t.read(s['start'], s['end'])
            name, body, rels = pick(objs[s['probe']], s, target, t)
            rows.append({'id': s['id'], 'start': s['start'], 'end': s['end'], 'probe': s['probe'],
                         'symbol': name.split('17h')[0], 'source_offset': len(blob), 'source_body_sha256': sha(body),
                         'target_body_sha256': sha(target),
                         'relocations': [{k: r[k] for k in ('offset', 'width', 'type', 'addend')} for r in rels],
                         'operands': operands(t, s, rels)})
            blob += body
        if args.write:
            (HERE / 'bodies.bin').write_bytes(blob)
            (HERE / 'records.json').write_text(json.dumps({
                'target_sha256': SHA,
                'compiler': subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip(),
                'records': rows}, indent=1) + chr(10))
        else:
            old = json.loads((HERE / 'records.json').read_text())['records']
            strip = lambda rs: [{k: v for k, v in r.items() if k not in ('symbol', 'operands')} for r in rs]
            assert blob == (HERE / 'bodies.bin').read_bytes() and strip(old) == strip(rows), 'rebuild differs'
            print('rebuild reproduces bodies.bin and the relocation lists')
        for neg in specs.get('negatives', []):
            probe, flags = neg[0], neg[1]
            expect = set(neg[2]) if len(neg) > 2 else None
            plain = flags == 'no inline control'
            found = build(probe, '' if plain else flags, patches, not plain)
            for s in specs['windows']:
                if s['probe'] != probe:
                    continue
                target = t.read(s['start'], s['end'])
                same = [(len(b), bp.compare(b, target, r)['relocation_qualified'] if len(b) == len(target) else False)
                        for n, b, r in found if s['symbol'] in n]
                if expect is not None and s['id'] not in expect:
                    assert same, f'{flags}: no body for {s["id"]}'
                    print(f'control {flags}: {s["start"]:#x} does not depend on this control (qualified: {any(q for _l, q in same)})')
                    continue
                assert same and not any(q for _l, q in same), f'{flags} still qualifies'
                print(f'control {flags}: {s["start"]:#x} lengths {sorted({l for l, _q in same})}'
                      f' against {len(target)}, not qualified')
    doc = json.loads((HERE / 'records.json').read_text())
    blob = (HERE / 'bodies.bin').read_bytes()
    total = raw = fields = 0
    assert [r['id'] for r in doc['records']] == [s['id'] for s in specs['windows']]
    for r, s in zip(doc['records'], specs['windows']):
        n = r['end'] - r['start']
        assert (r['start'], r['end']) == (s['start'], s['end']) and t.fde[r['start']] == r['end'], 'FDE extent'
        target = t.read(r['start'], r['end'])
        body = blob[r['source_offset']:r['source_offset'] + n]
        assert sha(body) == r['source_body_sha256'] and sha(target) == r['target_body_sha256']
        c = bp.compare(body, target, r['relocations'])
        assert c['relocation_qualified'], r['id']
        again = [{k: v for k, v in o.items() if k not in ('probe_symbol', 'literal_bytes', 'literal_sha256')} for o in r['operands']]
        for o in r['operands']:
            if 'literal_bytes' in o:
                d = int(o['target'], 16)
                assert sha(t.read(d, d + o['literal_bytes'])) == o['literal_sha256'], 'literal'
        fresh = operands(t, s, [dict(x, symbol='') for x in r['relocations']])
        assert again == [{k: v for k, v in o.items() if k not in ('probe_symbol', 'literal_bytes', 'literal_sha256')} for o in fresh]
        masked = {i for x in r['relocations'] for i in range(x['offset'], x['offset'] + x['width'])}
        for i in set(range(n)) - masked:
            bad = bytearray(body)
            bad[i] ^= 1
            assert not bp.compare(bytes(bad), target, r['relocations'])['relocation_qualified']
        print(f'{r["start"]:#x}..{r["end"]:#x} {n} B: {c["raw_equal_bytes"]} raw equal,'
              f' {c["relocation_bytes"]} relocation, {n - len(masked)} single-byte changes rejected')
        total += n
        raw += c['raw_equal_bytes']
        fields += c['relocation_bytes']
    print(f'PASS {len(doc["records"])} windows, {total} B, {raw} raw equal, {fields} relocation')


if __name__ == '__main__':
    main()
