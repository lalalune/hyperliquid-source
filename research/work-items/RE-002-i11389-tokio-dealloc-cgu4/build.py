"""RE-002 #11389 node #115: tokio 1.53.1 raw::dealloc bodies whose Box<dyn Any> cleanup is out of line.

--build:    compile harness/ (rustc 1.95.0, release, ThinLTO, *4* codegen units, -C save-temps) and extract every
            tokio raw::dealloc body (>= 64 bytes) with its relocations into bodies.bin / bodies.json.
--match:    (a) registered node #115 windows that are not relocation-qualified against their current source but are
            against a compiled body become replacement records; (b) unregistered complete .text FDEs that are
            relocation-qualified against a compiled body become new records. Both must pass the destination checks
            below. Writes census.json. --register also rewrites the registry rows (replacements keep the replaced row
            as prior_candidate) and the shard for new windows.
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, glob, hashlib, json, os, re, struct, subprocess, sys
from collections import Counter
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry  # noqa: E402
from byte_windows_io import replace_windows  # noqa: E402

HERE = Path('research/work-items/RE-002-i11389-tokio-dealloc-cgu4')
ELF = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = 'research/byte-windows/vendored-crates-tokio-dealloc-cgu4.json'
PREFIX = 'node115-tokio-dealloc-cgu4-'
# Only raw::dealloc. A development run that also extracted this build's cell drops (357 B x38) and Harness::shutdown
# bodies (256/262/278/294/358 B) found no further partial or unregistered window for them (offline.log).
PATTERN = r'tokio7runtime4task3raw7dealloc'
MIN_LEN = 64
ABSOLUTE = (10, 11, 23)
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300
# GOT slots of the shared callees, taken from the relocation-qualified tokio cell windows of
# research/work-items/RE-001-node115-foundation-tokio-cell-variants/windows.json (bound_to_registered).
CELL_VARIANTS = Path('research/work-items/RE-001-node115-foundation-tokio-cell-variants/windows.json')
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def role(symbol):
    if 'Arc$LT$T$C$A$GT$9drop_slow' in symbol: return 'Arc::drop_slow'
    if symbol in ('_rjem_sdallocx', '_Unwind_Resume'): return symbol
    if 'panic_in_cleanup' in symbol: return 'panic_in_cleanup'
    return None


def obj_functions(b, pattern):
    shoff, = struct.unpack_from('<Q', b, 40); shnum, shstr = struct.unpack_from('<HH', b, 60)
    sh = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + 64 * i) for i in range(shnum)]
    def name(tab, off): return b[tab + off:b.index(0, tab + off)].decode()
    names = [name(sh[shstr][4], s[0]) for s in sh]
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2); strtab = sh[symtab][6]
    syms = []
    for k in range(sh[symtab][5] // 24):
        st_name, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', b, sh[symtab][4] + 24 * k)
        syms.append((name(sh[strtab][4], st_name), info, shndx, value, size))
    out = {}
    for nm, info, shndx, value, size in syms:
        if info % 16 != 2 or not re.search(pattern, nm): continue
        s = sh[shndx]; body = b[s[4] + value:s[4] + value + size]
        rels = []
        for r in sh:
            if r[1] == 4 and r[7] == shndx:
                for k in range(r[5] // 24):
                    off, inf, add = struct.unpack_from('<QQq', b, r[4] + 24 * k)
                    if value <= off < value + size:
                        sym = syms[inf // 2**32]
                        rels.append({'offset': off - value, 'kind': inf % 2**32, 'width': 4, 'addend': add,
                                     'symbol': sym[0] or names[sym[2]]})
        out[nm] = (body, sorted(rels, key=lambda x: x['offset']))
    return out


def layout(body):
    hooks, size = None, None
    for i in MD.disasm(body, 0):
        for m in re.findall(r'rbx \+ (0x[0-9a-f]+)\]', i.op_str):
            hooks = max(hooks or 0, int(m, 16))
        if i.mnemonic == 'mov' and re.fullmatch(r'esi, 0x[0-9a-f]+', i.op_str):
            size = int(i.op_str.split(', ')[1], 16)
    return hooks, size


def build():
    tgt = Path('work/tdc-target').resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(tgt), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', 'build', '--release', '--locked', '--offline'], cwd=HERE / 'harness', env=env, check=True)
    objs = sorted(glob.glob(str(tgt / 'release/deps/hl_tcell_bin-*.hl_tcell_bin.*-cgu.*.rcgu.o')))
    assert objs, 'no codegen unit objects'
    fns = {}
    for o in objs:
        for nm, v in obj_functions(Path(o).read_bytes(), PATTERN).items():
            assert nm not in fns or fns[nm] == v, nm
            fns[nm] = v
    blob, recs = b'', []
    for nm in sorted(fns):
        body, rels = fns[nm]
        if len(body) < MIN_LEN: continue
        kind = 'dealloc' if 'raw7dealloc' in nm else ('shutdown' if '8shutdown' in nm else 'cell_drop')
        hooks, size = layout(body)
        recs.append({'symbol': nm, 'kind': kind, 'hooks_offset': None if kind == 'shutdown' else hooks,
                     'cell_size': size, 'offset': len(blob), 'length': len(body),
                     'body_sha256': hashlib.sha256(body).hexdigest(), 'relocations': rels})
        blob += body
    (HERE / 'bodies.bin').write_bytes(blob)
    rustc = subprocess.run(['rustc', '-V'], capture_output=True, text=True).stdout.strip()
    meta = {'rustc': rustc, 'profile': 'release, opt-level 3, overflow-checks, ThinLTO, codegen-units 4, -C save-temps',
            'objects': len(objs), 'bodies': recs}
    (HERE / 'bodies.json').write_text(json.dumps(meta, indent=1) + '\n', encoding="utf-8")
    print('objects', len(objs), 'bodies', len(recs), 'bytes', len(blob),
          'lengths', dict(Counter((r['kind'], r['length']) for r in recs)))


def registered_comparison(w, cache):
    """Compare a registered window with its own current source (as tools/byte_progress.load_coverage does)."""
    def load(path):
        if path not in cache: cache[path] = Path(path).read_bytes()
        return cache[path]
    src = load(w['source']['path'])
    if w['source'].get('encoding') == 'hex': src = bytes.fromhex(src.decode('ascii'))
    o = w['source'].get('offset', 0); src = src[o:o + w['source'].get('length', w['end'] - w['start'])]
    rels = []
    if w.get('relocations'):
        key = ('json', w['relocations']['path'])
        if key not in cache: cache[key] = json.loads(load(w['relocations']['path']))
        rels = cache[key]
        for p in w['relocations']['pointer']: rels = rels[p]
        if isinstance(rels, dict): rels = [rels]
    return src, rels


def match(register):
    B = Path(ELF).read_bytes(); assert hashlib.sha256(B).hexdigest() == SHA
    def rd(va, n): return B[TEXT_OFF + va - TEXT_VA:TEXT_OFF + va - TEXT_VA + n]
    allowed = {}
    for r in json.loads(CELL_VARIANTS.read_text(encoding="utf-8"))['records']:
        for x in r['relocation_destinations']:
            if x['bound_to_registered'] and role(x['symbol']):
                allowed.setdefault(role(x['symbol']), set()).add(int(x['va'], 16))
    rows = csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')
    fdes = [(int(r['start_va'], 16), int(r['end_va'], 16)) for r in rows if r['section'] == '.text']
    fde_starts = {s for s, e in fdes}; fde_set = set(fdes)
    blob = (HERE / 'bodies.bin').read_bytes()
    bodies = json.loads((HERE / 'bodies.json').read_text(encoding="utf-8"))['bodies']
    lengths = {b['length'] for b in bodies}
    def src(b): return blob[b['offset']:b['offset'] + b['length']]
    def dest(va, r):
        P = va + r['offset']; v, = struct.unpack('<i', rd(P, 4))
        return v if r['kind'] in ABSOLUTE else P + v - r['addend']
    reg = load_registry('.')
    node = [w for w in reg['windows'] if w['target'] == 'node115']
    at = {w['start']: w for w in node}
    def check(s, b):
        """Destination checks: shared callees through the GOT slots of the qualified cell windows, local calls to FDE starts."""
        out = []
        for r in b['relocations']:
            d = dest(s, r); ro = role(r['symbol'])
            if ro:
                if d not in allowed.get(ro, ()): return None
                out.append({'offset': r['offset'], 'role': ro, 'va': hex(d), 'bound': True})
            else:
                if r['kind'] != 4 or d not in fde_starts: return None
                out.append({'offset': r['offset'], 'role': 'local call', 'va': hex(d), 'bound': False,
                            'compiled_callee': re.sub(r'17h[0-9a-f]{16}E$', '', r['symbol'].removeprefix('.text.')),
                            'registered_window_at_destination': at[d]['id'] if d in at else None,
                            'registered_label_at_destination': at[d]['label'] if d in at else None})
        return out
    iv = sorted((w['start'], w['end']) for w in node); ivs = [s for s, e in iv]
    def overlaps(s, e):
        i = bisect.bisect_left(ivs, e); return any(iv[j][1] > s for j in range(max(0, i - 64), i))
    records, rejected, cache = [], {}, {}
    def comp(res): return {k: res[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                                               'equal_non_relocation_bytes', 'raw_equal', 'relocation_qualified')}
    def record(rid, s, e, b, res, dests, extra):
        return {'id': rid, 'start': s, 'end': e, 'kind': b['kind'], 'hooks_offset': b['hooks_offset'],
                'cell_size': b['cell_size'], 'body': b['symbol'], 'source_offset': b['offset'],
                'source_body_sha256': b['body_sha256'], 'target_body_sha256': hashlib.sha256(rd(s, e - s)).hexdigest(),
                'comparison': comp(res), **extra,
                'relocations': [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in b['relocations']],
                'relocation_destinations': dests}
    # (a) registered windows that stay partial against their own source
    for w in node:
        n = w['end'] - w['start']
        if n not in lengths or w.get('comparison_mode', 'offset-aligned') != 'offset-aligned': continue
        T = rd(w['start'], n)
        cand = [b for b in bodies if b['length'] == n]
        hits = [(b, compare(src(b), T, b['relocations'])) for b in cand]
        hits = [(b, r) for b, r in hits if r['relocation_qualified']]
        if not hits: continue
        prior = w['prior_candidate'] if w['evidence'] == str(HERE / 'census.json') else w  # re-run after --register
        old_src, old_rels = registered_comparison(prior, cache)
        old = compare(old_src, T, old_rels)
        if old['relocation_qualified']: continue
        b, res = hits[0]
        dests = check(w['start'], b)
        if dests is None or (w['start'], w['end']) not in fde_set:
            rejected[hex(w['start'])] = 'destination or FDE check'; continue
        records.append(record(w['id'], w['start'], w['end'], b, res, dests, {
            'replaces': {'id': w['id'], 'label': prior['label'], 'evidence': prior['evidence'],
                         'source_body_sha256': prior['source']['body_sha256'],
                         'non_relocation_differences': old['non_relocation_bytes'] - old['equal_non_relocation_bytes']}}))
    # (b) unregistered complete .text FDEs
    seen = {r['start'] for r in records}
    for b in bodies:
        n = b['length']
        for s, e in fdes:
            if e - s != n or s in seen or overlaps(s, e): continue
            res = compare(src(b), rd(s, n), b['relocations'])
            if not res['relocation_qualified']: continue
            dests = check(s, b)
            if dests is None:
                rejected[hex(s)] = 'destination check'; continue
            seen.add(s)
            records.append(record(PREFIX + '%x' % s, s, e, b, res, dests, {'replaces': None}))
    records.sort(key=lambda r: r['start'])
    rejected = {k: v for k, v in rejected.items() if int(k, 16) not in seen}
    summary = {'windows': len(records), 'replaced': sum(1 for r in records if r['replaces']),
               'new': sum(1 for r in records if not r['replaces']),
               'bytes': sum(r['end'] - r['start'] for r in records),
               'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
               'replaced_non_relocation_differences': sum(r['replaces']['non_relocation_differences'] for r in records if r['replaces']),
               'by_kind_length': {'%s/%d' % k: v for k, v in sorted(Counter((r['kind'], r['end'] - r['start']) for r in records).items())},
               'compiled_bodies': len(bodies), 'rejected': len(rejected),
               'bound_got_fields': sum(d['bound'] for r in records for d in r['relocation_destinations']),
               'local_call_fields': sum(not d['bound'] for r in records for d in r['relocation_destinations'])}
    out = {'schema_version': 1, 'work_item': 'RE-002', 'issue': 11389, 'target': ELF, 'target_sha256': SHA,
           'summary': summary, 'allowed_got_slots': {k: sorted(hex(x) for x in v) for k, v in sorted(allowed.items())},
           'records': records, 'rejected': rejected, 'captured_binary_executed': False}
    (HERE / 'census.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    if register: write_registry(records, blob)
    print(json.dumps(summary, indent=1))


def row_for(i, r, blob):
    ev = str(HERE / 'census.json'); so, n = r['source_offset'], r['end'] - r['start']
    what = {'dealloc': 'tokio::runtime::task::raw::dealloc', 'shutdown': 'tokio::runtime::task::harness::Harness<T, S>::shutdown'}.get(
        r['kind'], 'drop_in_place::<tokio::runtime::task::core::Cell<F, S>>')
    lay = ('trailer hooks at %#x, future size %#x, cell size %#x' % (r['hooks_offset'], r['hooks_offset'] - 0x58, r['cell_size'])
           if r['hooks_offset'] else 'cell size %#x' % (r['cell_size'] or 0))
    return {'id': r['id'], 'label': ('tokio (1.53.1) %s, %s, Box<dyn Any> drop out of line [layout-equivalent '
                                     'representative F = (D, [u64; N]); future drop callee unverified] (%#x)') % (what, lay, r['start']),
            'component': 'foundation', 'dependency': 'vendored-crates', 'target': 'node115',
            'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
            'source': {'path': str(HERE / 'bodies.bin'), 'encoding': 'binary', 'offset': so, 'length': n,
                       'body_sha256': hashlib.sha256(blob[so:so + n]).hexdigest()},
            'source_kind': 'rustc 1.95.0 compiler object (layout-equivalent harness, 4 codegen units)',
            'boundary_basis': 'Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body of the same length',
            'evidence': ev, 'relocations': {'path': ev, 'pointer': ['records', i, 'relocations']}}


def write_registry(records, blob):
    ev = str(HERE / 'census.json')
    live = {w['id']: w for w in load_registry('.')['windows']}
    index = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
    pins = index['evidence_sha256']
    pins[ev] = hashlib.sha256((HERE / 'census.json').read_bytes()).hexdigest()
    pins[str(HERE / 'bodies.bin')] = hashlib.sha256(blob).hexdigest()
    repl, new = {}, []
    for i, r in enumerate(records):
        row = row_for(i, r, blob)
        if r['replaces']:
            old = live[r['id']]
            if old['evidence'] == ev: old = old['prior_candidate']
            assert old['source']['body_sha256'] == r['replaces']['source_body_sha256'], r['id']
            row['prior_candidate'] = old
            repl[r['id']] = row
        else:
            new.append(row)
    if repl: replace_windows('.', repl, pins)
    if new:
        Path(SHARD).write_text(json.dumps({'schema_version': 1, 'windows': new}, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
        index = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
        if SHARD not in index['shards']: index['shards'].append(SHARD)
        index['evidence_sha256'] = pins
        Path('research/byte-windows.json').write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    elif not repl:
        index['evidence_sha256'] = pins
        Path('research/byte-windows.json').write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    print('replaced', len(repl), 'new', len(new))


if __name__ == '__main__':
    if '--build' in sys.argv: build()
    if '--match' in sys.argv or '--register' in sys.argv: match('--register' in sys.argv)
