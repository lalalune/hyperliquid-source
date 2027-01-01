"""RE-001 node #115: serde_json pretty SerializeMap::serialize_entry writers for more entry strides.

--generate: write src/lib.rs from the RE-008 probe crate (fields.rs) with one field writer per
            stride in STRIDES (key u64, value Field<N>, align 8).
--build:    compile the crate with rustc 1.95.0 as RE-008 verify_helpers.py does (base and
            -Cpasses=default<O3>) and extract every entry writer body with its relocations.
--match:    compare unregistered complete .text FDEs against every compiled body of the same length;
            write windows.json. --register also writes the registry shard.
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, hashlib, json, os, re, struct, subprocess, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry

HERE = Path('research/work-items/RE-001-node115-foundation-json-entry-variants')
PROBE = Path('research/work-items/RE-008-node115-consensus-referenced-helpers/fields.rs')
ELF = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = 'research/byte-windows/foundation-json-entry-variants.json'
PREFIX = 'node115-jsonentry-variant-'
CANON_PREFIX = 'node115-re008-referenced-'
SERDE = 'src/node-runtime/vendor/serde_json-1.0.154'
REMAP = '/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json'
STRIDES = list(range(8, 0x188, 8))
FLAGS = {'base': [], 'optimized': ['-Cpasses=default<O3>']}
def obj_functions(b, pattern):
    shoff, = struct.unpack_from("<Q", b, 40); shnum, shstr = struct.unpack_from("<HH", b, 60)
    sh = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + 64 * i) for i in range(shnum)]
    def name(tab, off): return b[tab + off:b.index(0, tab + off)].decode()
    names = [name(sh[shstr][4], s[0]) for s in sh]
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2); strtab = sh[symtab][6]
    syms = []
    for k in range(sh[symtab][5] // 24):
        st_name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, sh[symtab][4] + 24 * k)
        syms.append((name(sh[strtab][4], st_name), info, shndx, value, size))
    out = {}
    for nm, info, shndx, value, size in syms:
        if info % 16 != 2 or not re.search(pattern, nm): continue
        s = sh[shndx]; body = b[s[4] + value:s[4] + value + size]
        rels = []
        for r in sh:
            if r[1] == 4 and r[7] == shndx:
                for k in range(r[5] // 24):
                    off, inf, add = struct.unpack_from("<QQq", b, r[4] + 24 * k)
                    if value <= off < value + size:
                        sym = syms[inf // 2**32]
                        rels.append({"offset": off - value, "kind": inf % 2**32, "width": 4, "addend": add,
                                     "symbol": sym[0] or names[sym[2]]})
        out[nm] = (body, sorted(rels, key=lambda x: x["offset"]))
    return out




def generate():
    src = PROBE.read_text(encoding="utf-8")
    head = src[:src.index('field!(entry0,')]
    tail = src[src.index('pub fn empty_field'):]
    lines = ['field!(entry%d, %d, u64, Field<%d>);' % (s, s, s // 8 - 1) for s in STRIDES]
    text = head.replace('RE-008. Independent ABI probes', 'RE-001 (derived from RE-008 fields.rs). Independent ABI probes')
    (HERE / 'src').mkdir(exist_ok=True)
    (HERE / 'src/lib.rs').write_text(text + '\n'.join(lines) + '\n\n' + tail, encoding="utf-8")
    print('strides', len(STRIDES))


def build():
    root = Path.cwd()
    dest = (root / 'work/jsonentry-target').resolve()
    env = dict(os.environ, CARGO_HOME=str(dest / 'empty'), CARGO_TARGET_DIR=str(dest / 'target'), CARGO_BUILD_JOBS='3',
               RUSTFLAGS='-Crelocation-model=pie --remap-path-prefix=%s=%s' % (root / SERDE, REMAP))
    blob, recs = b'', []
    for mode, flags in FLAGS.items():
        deps = dest / 'target/release/deps'
        for stale in list(deps.glob('*json_entry_variants-*')) + list((dest / 'target/release/.fingerprint').glob('json_entry_variants-*')):
            subprocess.run(['rm', '-rf', str(stale)], check=True)
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--manifest-path', str(HERE / 'Cargo.toml'), '--offline', '--locked',
                        '--lib', '--release', '--', '--emit=obj', *flags], cwd=root, env=env, check=True)
        new = set(deps.glob('json_entry_variants-*.o'))
        assert len(new) == 1, new
        fns = obj_functions(new.pop().read_bytes(), r'json_entry_variants[0-9]+entry[0-9]+17h')
        for nm in sorted(fns, key=lambda n: int(re.search(r'entry([0-9]+)17h', n).group(1))):
            body, rels = fns[nm]
            stride = int(re.search(r'entry([0-9]+)17h', nm).group(1))
            recs.append({'symbol': nm, 'mode': mode, 'stride': stride, 'offset': len(blob), 'length': len(body),
                         'body_sha256': hashlib.sha256(body).hexdigest(), 'relocations': rels})
            blob += body
    (HERE / 'bodies.bin').write_bytes(blob)
    rustc = subprocess.run(['rustc', '+1.95.0', '-V'], capture_output=True, text=True).stdout.strip()
    meta = {'rustc': rustc, 'profile': 'release, opt-level 3, overflow-checks, codegen-units 1, --emit=obj, -Crelocation-model=pie; mode optimized adds -Cpasses=default<O3>',
            'bodies': recs}
    (HERE / 'bodies.json').write_text(json.dumps(meta, indent=1) + '\n', encoding="utf-8")
    print('bodies', len(recs), 'bytes', len(blob))


def match(register):
    B = Path(ELF).read_bytes(); assert hashlib.sha256(B).hexdigest() == SHA
    text_va, text_off = 0x1419300, 0x1418300
    def rd(va, n): return B[text_off + va - text_va:text_off + va - text_va + n]
    reg = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
    node = [w for w in load_registry('.')['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)]
    iv = sorted((w['start'], w['end']) for w in node); ivs = [s for s, e in iv]
    def overlaps(s, e):
        i = bisect.bisect_left(ivs, e); return any(iv[j][1] > s for j in range(max(0, i - 64), i))
    rows = csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')
    fdes = [(int(r['start_va'], 16), int(r['end_va'], 16)) for r in rows if r['section'] == '.text']
    fde_starts = {s for s, e in fdes}
    blob = (HERE / 'bodies.bin').read_bytes()
    bodies = json.loads((HERE / 'bodies.json').read_text(encoding="utf-8"))['bodies']
    def dest(va, r):
        P = va + r['offset']; v, = struct.unpack('<i', rd(P, 4)); return P + v - r['addend']
    def free(r): return 'collect' in r['symbol']
    def src(b): return blob[b['offset']:b['offset'] + b['length']]
    canon = [w for w in node if w['id'].startswith(CANON_PREFIX) and 'serialize_entry' in w['label']]
    allowed, reproduced = {}, set()
    for w in canon:
        n = w['end'] - w['start']
        for b in bodies:
            if b['length'] != n or not compare(src(b), rd(w['start'], n), b['relocations'])['relocation_qualified']: continue
            allowed.setdefault(tuple(dest(w['start'], r) for r in b['relocations'] if not free(r)), w['id']); reproduced.add(w['id'])
    records, rejected, seen = [], {}, set()
    for b in bodies:
        n = b['length']
        for s, e in fdes:
            if e - s != n or s in seen or overlaps(s, e): continue
            res = compare(src(b), rd(s, n), b['relocations'])
            if not res['relocation_qualified']: continue
            key = tuple(dest(s, r) for r in b['relocations'] if not free(r))
            coll = [dest(s, r) for r in b['relocations'] if free(r)]
            if key not in allowed or len(coll) != 1 or coll[0] not in fde_starts:
                rejected[hex(s)] = 'relocation destination check'; continue
            seen.add(s)
            dests = [{'offset': r['offset'], 'symbol': r['symbol'], 'va': hex(dest(s, r)), 'bound_to_canonical': not free(r)}
                     for r in b['relocations']]
            comp = {k: res[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                                        'equal_non_relocation_bytes', 'raw_equal', 'relocation_qualified')}
            records.append({'id': PREFIX + '%x' % s, 'start': s, 'end': e, 'stride': b['stride'], 'mode': b['mode'],
                            'binding_canonical': allowed[key], 'body': b['symbol'], 'source_offset': b['offset'],
                            'source_body_sha256': b['body_sha256'], 'target_body_sha256': hashlib.sha256(rd(s, n)).hexdigest(),
                            'comparison': comp, 'relocations': [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in b['relocations']],
                            'relocation_destinations': dests})
    records.sort(key=lambda r: r['start'])
    rejected = {k: v for k, v in rejected.items() if int(k, 16) not in seen}
    summary = {'windows': len(records), 'bytes': sum(r['end'] - r['start'] for r in records),
               'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
               'strides_matched': sorted({r['stride'] for r in records}), 'compiled_bodies': len(bodies),
               'registered_windows_reproduced': len(reproduced), 'registered_windows_considered': len(canon), 'canonical_binding_sets': len(allowed),
               'rejected_on_destination': len(rejected)}
    out = {'schema_version': 1, 'work_item': 'RE-001', 'target': ELF, 'target_sha256': SHA, 'summary': summary,
           'canonical_bindings': sorted(set(allowed.values())), 'registered_reproduced': sorted(reproduced), 'records': records, 'rejected': rejected,
           'captured_binary_executed': False}
    (HERE / 'windows.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    if register: write_shard(reg, records, blob)
    print(json.dumps(summary, indent=1))


def write_shard(reg, records, blob):
    ev = str(HERE / 'windows.json'); ws = []
    for i, r in enumerate(records):
        so, n = r['source_offset'], r['end'] - r['start']
        label = ('serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, entry stride %#x, align 8 '
                 '[layout-equivalent representative (u64, Field<%d>); collect callee unverified] (%#x)') % (r['stride'], r['stride'] // 8 - 1, r['start'])
        ws.append({'id': r['id'], 'label': label, 'component': 'foundation', 'dependency': 'vendored-crates',
                   'target': 'node115', 'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                   'source': {'path': str(HERE / 'bodies.bin'), 'encoding': 'binary', 'offset': so, 'length': n,
                              'body_sha256': hashlib.sha256(blob[so:so + n]).hexdigest()},
                   'source_kind': 'rustc 1.95.0 compiler object (layout-equivalent harness)',
                   'boundary_basis': 'Complete .eh_frame .text FDE; full body compares relocation-qualified with the compiled entry writer of the same length',
                   'evidence': ev, 'relocations': {'path': ev, 'pointer': ['records', i, 'relocations']}})
    Path(SHARD).write_text(json.dumps({'schema_version': 1, 'windows': ws}, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    if SHARD not in reg['shards']: reg['shards'].append(SHARD)
    reg['evidence_sha256'][ev] = hashlib.sha256((HERE / 'windows.json').read_bytes()).hexdigest()
    reg['evidence_sha256'][str(HERE / 'bodies.bin')] = hashlib.sha256(blob).hexdigest()
    Path('research/byte-windows.json').write_text(json.dumps(reg, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")


if '--generate' in sys.argv: generate()
if '--build' in sys.argv: build()
if '--match' in sys.argv or '--register' in sys.argv: match('--register' in sys.argv)
