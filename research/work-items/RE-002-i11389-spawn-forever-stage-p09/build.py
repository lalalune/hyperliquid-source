"""RE-002 #11389 node #115: rebuild compiled bodies in a project-authored harness and compare them with #115 windows.
(Matcher copied from RE-002-i11389-tokio-metrics-spawn; the build step prepares a scratch source tree first.)

--build:    write work/i11389-sfs-src (every src/ entry linked, node115-base copied with harness/base-probe.rs
            inserted into src/worker.rs) and work/i11389-sfs-harness (Cargo.toml from harness/Cargo.toml.in,
            harness/src, harness/Cargo.lock), then compile it (rustc 1.95.0, release, opt-level 3, overflow checks, ThinLTO; one binary per entry of
            config bins, each with its own codegen-units count,
            -C save-temps) and extract every function whose symbol matches PATTERN from the post-ThinLTO objects of
            the harness crate, with its relocations, into bodies.bin / bodies.json.
--match:    (a) registered node #115 windows that are not relocation-qualified against their current source but are
            against a compiled body of the role allowed for that window become replacement records; (b) unregistered
            complete .text FDEs that are relocation-qualified against a compiled body become new records. Every
            relocation field must resolve: PLT32 to an FDE start or the .plt, GOTPCREL(X) to a .got slot whose
            R_X86_64_RELATIVE value is an FDE start, PC32 into .rodata/.data.rel.ro/.data, GOTTPOFF through the named
            psABI IE->LE relaxation. Each compiled callee symbol must resolve to one node address over all records.
            Writes census.json. --register also writes the registry rows (replacements keep the replaced row as
            prior_candidate) and the shard for new windows.
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, glob, hashlib, json, os, re, struct, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry, relaxation_bytes, TLS_RELAXATIONS  # noqa: E402
from byte_windows_io import replace_windows  # noqa: E402

CONFIG = json.loads(Path(__file__).with_name('config.json').read_text(encoding="utf-8"))
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
ELF = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_DIR = Path(CONFIG['target_dir'])
ABSOLUTE = (10, 11, 23)
GOT_KINDS = (9, 41, 42)


def demangle_key(symbol):
    """Compiled callee identity (one instance per symbol hash) without the LLVM promotion suffix."""
    return re.sub(r'\.llvm\.\d+$', '', symbol.removeprefix('.text.'))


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


ANCHOR = 'struct Measured<T> {'


def prepare(probe=True, units=None):
    """Scratch tree: the repository src/ entries linked, node115-base copied with the probe; the harness manifest."""
    import shutil
    srcdir = Path('work/i11389-sfs-src').resolve(); hdir = Path('work/i11389-sfs-harness').resolve()
    for d in (srcdir, hdir):
        if d.exists(): shutil.rmtree(d)
    srcdir.mkdir(parents=True); (hdir / 'src').mkdir(parents=True)
    for entry in sorted(Path('src').iterdir()):
        if entry.name == 'node115-base':
            shutil.copytree(entry, srcdir / entry.name, ignore=shutil.ignore_patterns('target'))
        else:
            (srcdir / entry.name).symlink_to(entry.resolve())
    worker = srcdir / 'node115-base/src/worker.rs'; text = worker.read_text(encoding="utf-8")
    assert text.count(ANCHOR) == 1
    if probe: worker.write_text(text.replace(ANCHOR, (HERE / 'harness/base-probe.rs').read_text(encoding="utf-8") + ANCHOR), encoding="utf-8")
    manifest = (HERE / 'harness/Cargo.toml.in').read_text(encoding="utf-8").replace('@SRC@', str(srcdir))
    if units is not None:
        old = '[profile.release.package.hl_fsup]\ncodegen-units = 4\n'; assert manifest.count(old) == 1
        manifest = manifest.replace(old, '[profile.release.package.hl_fsup]\ncodegen-units = %d\n' % units)
    (hdir / 'Cargo.toml').write_text(manifest, encoding="utf-8")
    shutil.copy(HERE / 'harness/Cargo.lock', hdir / 'Cargo.lock')
    shutil.copy(HERE / 'harness/src/main.rs', hdir / 'src/main.rs')
    shutil.copy('rust-toolchain.toml', hdir / 'rust-toolchain.toml')
    return hdir


def build():
    tgt = TARGET_DIR.resolve()
    hdir = prepare()
    env = dict(os.environ, CARGO_TARGET_DIR=str(tgt), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', 'build', '--release', '--locked', '--offline'], cwd=hdir, env=env, check=True)
    objs, fns = [], {}
    for binname, units in CONFIG['bins']:  # the bodies of each binary keep their own symbol space
        bobjs = sorted(glob.glob(str(tgt / 'release/deps/{0}-*.{0}.*-cgu.*.rcgu.o'.format(binname))))
        assert len({o.split('-cgu.')[1].split('.')[0] for o in bobjs}) == units, (binname, len(bobjs))
        objs += bobjs; seen = {}
        for o in bobjs:
            for nm, v in obj_functions(Path(o).read_bytes(), CONFIG['pattern']).items():
                if nm in seen and seen[nm] != v:  # a local copy of the same symbol in another codegen unit
                    nm = '%s#%s' % (nm, Path(o).name.split('-cgu.')[1].split('.')[0])
                seen[nm] = v
        for nm, v in seen.items(): fns['%s@%s' % (nm, binname)] = (v, units)
    blob, recs = b'', []
    for nm in sorted(fns):
        (body, rels), units = fns[nm]
        if len(body) < CONFIG['min_len']: continue
        role = next((k for k, p in CONFIG['roles'].items() if re.search(p, nm)), None)
        recs.append({'symbol': nm, 'role': role, 'codegen_units': units, 'offset': len(blob), 'length': len(body),
                     'body_sha256': hashlib.sha256(body).hexdigest(), 'relocations': rels})
        blob += body
    (HERE / 'bodies.bin').write_bytes(blob)
    rustc = subprocess.run(['rustc', '-V'], capture_output=True, text=True).stdout.strip()
    meta = {'rustc': rustc, 'profile': 'release, opt-level 3, overflow-checks, ThinLTO, -C save-temps; codegen-units per binary %s'
            % ', '.join('%s=%d' % (b, u) for b, u in CONFIG['bins']), 'objects': len(objs), 'bodies': recs}
    (HERE / 'bodies.json').write_text(json.dumps(meta, indent=1) + '\n', encoding="utf-8")
    print('objects', len(objs), 'bodies', len(recs), 'bytes', len(blob),
          'roles', dict(Counter((r['role'], r['length']) for r in recs)))


class Node:
    def __init__(self):
        self.B = Path(ELF).read_bytes(); assert hashlib.sha256(self.B).hexdigest() == SHA
        b = self.B
        shoff, = struct.unpack_from('<Q', b, 40); shnum, shstr = struct.unpack_from('<HH', b, 60)
        sh = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + 64 * i) for i in range(shnum)]
        def name(off): return b[sh[shstr][4] + off:b.index(0, sh[shstr][4] + off)].decode()
        self.sections = {name(s[0]): (s[3], s[3] + s[5], s[4]) for s in sh}
        self.relative, self.globdat = {}, {}
        da, de, do = self.sections['.dynsym']; sa, se, so = self.sections['.dynstr']
        def dynname(i):
            st, = struct.unpack_from('<I', b, do + 24 * i)
            return b[so + st:b.index(0, so + st)].decode()
        a, e, o = self.sections['.rela.dyn']
        for k in range((e - a) // 24):
            off, inf, add = struct.unpack_from('<QQq', b, o + 24 * k)
            if inf % 2**32 == 8: self.relative[off] = add
            elif inf % 2**32 == 6: self.globdat[off] = dynname(inf // 2**32)
        rows = csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')
        self.fdes = [(int(r['start_va'], 16), int(r['end_va'], 16)) for r in rows if r['section'] == '.text']
        self.fde_starts = {s for s, e in self.fdes}; self.fde_set = set(self.fdes)
        # functions without an FDE (e.g. nounwind cold panics) count as call targets only where a window starts
        self.window_starts = {w['start'] for w in load_registry('.')['windows'] if w['target'] == 'node115'}

    def rd(self, va, n):
        a, e, o = self.sections['.text']
        return self.B[o + va - a:o + va - a + n]

    def section_of(self, va):
        return next((k for k, (a, e, o) in self.sections.items() if a <= va < e and k), None)


def with_relaxations(src, tgt, rels):
    out = []
    for r in rels:
        r = {k: r[k] for k in ('offset', 'kind', 'width', 'addend')}
        if r['kind'] in (19, 22):
            names = [n for n in TLS_RELAXATIONS if relaxation_bytes(src, tgt, r['offset'], r['kind'], n) is not None]
            if not names: return None
            r['relaxation'] = names[0]
        out.append(r)
    return out


def try_compare(src, tgt, rels):
    rr = with_relaxations(src, tgt, rels)
    if rr is None: return None, None
    try: return compare(src, tgt, rr), rr
    except ValueError: return None, None


def destinations(node, va, body):
    """Resolve every relocation field of a candidate window, or None if one does not resolve as required."""
    out = []
    for r in body['relocations']:
        P = va + r['offset']; v, = struct.unpack('<i', node.rd(P, 4))
        sym = demangle_key(r['symbol'])
        if r['kind'] == 22:
            out.append({'offset': r['offset'], 'kind': 22, 'callee': sym, 'node': 'tls-le %d' % v}); continue
        d = v if r['kind'] in ABSOLUTE else P + v - r['addend']
        sec = node.section_of(d)
        if r['kind'] == 4:
            if not (d in node.fde_starts or sec == '.plt'): return None
            out.append({'offset': r['offset'], 'kind': 4, 'callee': sym, 'node': hex(d), 'section': sec})
        elif r['kind'] in GOT_KINDS:
            if sec == '.text' and r['kind'] in (41, 42):  # relaxed GOTPCRELX: lea/call of the function itself
                if d not in node.fde_starts: return None
                out.append({'offset': r['offset'], 'kind': r['kind'], 'callee': sym, 'node': hex(d), 'section': sec,
                            'relaxed': True}); continue
            if sec != '.got': return None
            if d in node.globdat:  # imported symbol: the dynamic symbol name must be the compiled callee
                if node.globdat[d] != r['symbol']: return None
                out.append({'offset': r['offset'], 'kind': r['kind'], 'callee': sym, 'node': 'dynsym ' + node.globdat[d],
                            'got_slot': hex(d), 'section': 'GLOB_DAT'}); continue
            if d not in node.relative: return None
            f = node.relative[d]
            fsec = node.section_of(f)
            if fsec == '.text' and f not in node.fde_starts and f not in node.window_starts: return None
            if fsec not in ('.text', '.data', '.bss', '.data.rel.ro', '.rodata', '.tdata', '.tbss'): return None
            out.append({'offset': r['offset'], 'kind': r['kind'], 'callee': sym, 'node': hex(f), 'got_slot': hex(d),
                        'section': fsec})
        elif r['kind'] == 2:
            if sec not in ('.rodata', '.data.rel.ro', '.data', '.text'): return None
            if sec == '.text' and d not in node.fde_starts: return None
            out.append({'offset': r['offset'], 'kind': 2, 'callee': sym, 'node': hex(d), 'section': sec})
        else:
            return None
    return out


def match(register):
    node = Node()
    blob = (HERE / 'bodies.bin').read_bytes()
    bodies = json.loads((HERE / 'bodies.json').read_text(encoding="utf-8"))['bodies']
    lengths = {b['length'] for b in bodies}
    def src(b): return blob[b['offset']:b['offset'] + b['length']]
    reg = load_registry('.')
    nw = [w for w in reg['windows'] if w['target'] == 'node115']
    at = {w['start']: w for w in nw}
    ev = str(HERE / 'census.json')
    def own_new(w): return w['evidence'] == ev and 'prior_candidate' not in w  # added by an earlier --register
    iv = sorted((w['start'], w['end']) for w in nw if not own_new(w)); ivs = [s for s, e in iv]
    def overlaps(s, e):
        i = bisect.bisect_left(ivs, e); return any(iv[j][1] > s for j in range(max(0, i - 64), i))
    records, rejected, cache, also = [], {}, {}, {}
    def comp(res): return {k: res[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                                               'equal_non_relocation_bytes', 'raw_equal', 'relocation_qualified')}
    def candidates(s, n, roles):
        T = node.rd(s, n); hits = []
        for b in bodies:
            if b['length'] != n or (roles is not None and b['role'] not in roles): continue
            res, rr = try_compare(src(b), T, b['relocations'])
            if res and res['relocation_qualified']: hits.append((b, res, rr))
        return hits
    def record(rid, s, e, b, res, rr, dests, extra, qualifying):
        for d in dests:
            if d['node'].startswith('0x') and int(d['node'], 16) in at:
                d['registered_label'] = at[int(d['node'], 16)]['label'][:160]
        return {'id': rid, 'start': s, 'end': e, 'role': b['role'], 'body': b['symbol'], 'codegen_units': b['codegen_units'],
                'source_offset': b['offset'],
                'source_body_sha256': b['body_sha256'],
                'target_body_sha256': hashlib.sha256(node.rd(s, e - s)).hexdigest(),
                'comparison': comp(res), 'qualifying_bodies': qualifying, **extra,
                'relocations': rr, 'relocation_destinations': dests}
    forced = {int(k, 16): v for k, v in CONFIG.get('window_roles', {}).items()}
    # (a) registered windows that stay partial against their own source
    for w in (nw if CONFIG.get('replace_registered', True) else []):
        n = w['end'] - w['start']
        if n not in lengths or own_new(w) or w.get('comparison_mode', 'offset-aligned') != 'offset-aligned': continue
        hits = candidates(w['start'], n, forced.get(w['start']))
        if not hits: continue
        prior = w['prior_candidate'] if w['evidence'] == ev else w
        old_src, old_rels = registered_comparison(prior, cache)
        old = compare(old_src, node.rd(w['start'], n), old_rels)
        if old['relocation_qualified']: continue
        b, res, rr = hits[0]
        dests = destinations(node, w['start'], b)
        if dests is None or (w['start'], w['end']) not in node.fde_set:
            rejected[hex(w['start'])] = 'destination or FDE check'; continue
        records.append(record(w['id'], w['start'], w['end'], b, res, rr, dests, {
            'replaces': {'id': w['id'], 'label': prior['label'], 'evidence': prior['evidence'],
                         'source_body_sha256': prior['source']['body_sha256'],
                         'non_relocation_differences': old['non_relocation_bytes'] - old['equal_non_relocation_bytes']}},
            len(hits)))
    # (b) unregistered complete .text FDEs
    seen = {r['start'] for r in records}
    for s, e in node.fdes:
        n = e - s
        if n not in lengths or s in seen or overlaps(s, e): continue
        hits = candidates(s, n, forced.get(s))
        if not hits: continue
        b, res, rr = hits[0]
        if b['role'] not in CONFIG.get('register_roles', [b['role']]):  # left to the lists that hold them
            also[hex(s)] = {'length': n, 'body': b['symbol'], 'raw_equal_bytes': res['raw_equal_bytes']}; continue
        dests = destinations(node, s, b)
        if dests is None:
            rejected[hex(s)] = 'destination check'; continue
        seen.add(s)
        records.append(record(CONFIG['prefix'] + '%x' % s, s, e, b, res, rr, dests, {'replaces': None}, len(hits)))
    # one node address per compiled callee over all records
    where = defaultdict(set)
    for r in records:
        for d in r['relocation_destinations']:
            if d['kind'] != 2: where[d['callee']].add(d['node'])
    standin = re.compile(CONFIG.get('standin_callees', '$^'))
    conflicts = {k: sorted(v) for k, v in where.items() if len(v) > 1 and not k.startswith('anon.') and not standin.search(k)}
    records.sort(key=lambda r: r['start'])
    rejected = {k: v for k, v in rejected.items() if int(k, 16) not in seen}
    summary = {'windows': len(records), 'replaced': sum(1 for r in records if r['replaces']),
               'new': sum(1 for r in records if not r['replaces']),
               'bytes': sum(r['end'] - r['start'] for r in records),
               'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
               'replaced_non_relocation_differences': sum(r['replaces']['non_relocation_differences'] for r in records if r['replaces']),
               'by_role_length': {'%s/%d' % k: v for k, v in sorted(Counter((r['role'], r['end'] - r['start']) for r in records).items())},
               'compiled_bodies': len(bodies), 'rejected': len(rejected), 'callee_conflicts': len(conflicts),
               'relocation_fields': sum(len(r['relocation_destinations']) for r in records)}
    out = {'schema_version': 1, 'work_item': 'RE-002', 'issue': 11389, 'target': ELF, 'target_sha256': SHA,
           'config': CONFIG, 'summary': summary, 'callee_conflicts': conflicts,
           'records': records, 'rejected': rejected, 'also_qualified_not_registered': also,
           'captured_binary_executed': False}
    (HERE / 'census.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    assert not conflicts, conflicts
    if register: write_registry(records, blob)
    print(json.dumps(summary, indent=1))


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


def row_for(i, r, blob):
    ev = str(HERE / 'census.json'); so, n = r['source_offset'], r['end'] - r['start']
    role = CONFIG['labels'][r['role']]
    return {'id': r['id'], 'label': '%s (%#x)' % (role['label'], r['start']),
            'component': 'foundation', 'dependency': role['dependency'], 'target': 'node115',
            'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
            'source': {'path': str(HERE / 'bodies.bin'), 'encoding': 'binary', 'offset': so, 'length': n,
                       'body_sha256': hashlib.sha256(blob[so:so + n]).hexdigest()},
            'source_kind': 'rustc 1.95.0 compiler object (project-authored harness, %d codegen units)' % r['codegen_units'],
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
    index = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
    index['evidence_sha256'] = pins
    if new:
        shard = CONFIG['shard']
        Path(shard).write_text(json.dumps({'schema_version': 1, 'windows': new}, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
        if shard not in index['shards']: index['shards'].append(shard)
    elif CONFIG['shard'] in index['shards']:  # no new window left (registered meanwhile by another packet)
        index['shards'].remove(CONFIG['shard']); Path(CONFIG['shard']).unlink()
    Path('research/byte-windows.json').write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    print('replaced', len(repl), 'new', len(new))


def controls():
    """Negative controls: the traced stage drop without the probe, and with it at other codegen-unit counts."""
    node = Node(); s = int(CONFIG['control_window'], 16); e = dict(node.fdes)[s]; T = node.rd(s, e - s)
    tgt = Path('work/i11389-sfs-ctl-target').resolve()
    for probe, units in CONFIG['controls']:
        hdir = prepare(probe, units)
        env = dict(os.environ, CARGO_TARGET_DIR=str(tgt), RUSTFLAGS='-C save-temps')
        subprocess.run(['cargo', 'build', '--release', '--locked', '--offline'], cwd=hdir, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        objs = sorted(glob.glob(str(tgt / 'release/deps/hl_fsup-*.hl_fsup.*-cgu.*.rcgu.o')))
        found = []
        for o in objs:
            for nm, (body, rels) in obj_functions(Path(o).read_bytes(), CONFIG['roles']['stage_drop']).items():
                res, _ = try_compare(body, T, rels) if len(body) == len(T) else (None, None)
                found.append((len(body), bool(res and res['relocation_qualified'])))
        print('control probe=%s hl_fsup codegen-units=%d objects=%d stage_drop (length, qualifies vs %s %d B): %s'
              % (probe, units, len(objs), CONFIG['control_window'], len(T), sorted(set(found))), flush=True)
        for f in objs: os.unlink(f)
    prepare()  # leave the registered configuration in place


if __name__ == '__main__':
    if '--build' in sys.argv: build()
    if '--controls' in sys.argv: controls()
    if '--match' in sys.argv or '--register' in sys.argv: match('--register' in sys.argv)
