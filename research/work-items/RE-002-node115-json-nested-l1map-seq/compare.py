"""RE-002 node #115: serde_json pretty collect_seq over nested L1Map pairs.

The source is the RE-002 trading-state encoder harness, copied into the build directory with one
change: the B-tree arm of the L1Map iterator calls an #[inline(never)] wrapper (TREE below).

--build DIR  copy and compile the harness with rustc 1.95.0 in DIR and write bodies.bin and bodies.json.
--check DIR  compile again in DIR and require identical bodies.bin and bodies.json.
--match      compare the bodies with the extents in targets.json and write windows.json.
--register   --match, then write the registry shard.
Static only: the captured node is read, never executed.
"""
import argparse
import collections
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry

REL = str(HERE.relative_to(ROOT))
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = 'research/byte-windows/dep-json-nested-l1map-seq.json'
PREFIX = 'node115-json-nested-l1map-seq-'
CRATE = 'trading_state_encoders_one'
HARNESS = ROOT / 'research/work-items/RE-002-node115-trading-state-encoders/harness'
UNITS = '24'
NESTED = 'collect_seq::<trading_state_encoders_one::l1_map::Iter<trading_state_encoders_one::User, trading_state_encoders_one::l1_map::L1Map<'
# FundingTracker.asset_to_premiums: an L1Map of Vec<f64> written through zmij.
PREMIUMS = 'collect_seq::<trading_state_encoders_one::l1_map::Iter<trading_state_encoders_one::exch::Perp, alloc::vec::Vec<f64>>>'
# zmij in one codegen unit keeps write::<f64> inside the 945-byte write_to_zmij_buffer, as in the node (0x5d0e4c0),
# so ThinLTO does not import the wrapper and the writer calls it through the GOT.
ZMIJ = '\n[profile.release.package.zmij]\ncodegen-units = 1\n'
# SeqMap (an IndexMap newtype) serialized by reference: #115 builds the iterator inside collect_seq, reading the
# entries Vec {cap, ptr, len} through the pointer it is given; the harness passes a ready Iter by value.
SEQ_OLD = 's.collect_seq(self.0.iter()) } }'
SEQ_NEW = 's.collect_seq(&self.0) } }'
SEQMAPS = ('collect_seq::<&indexmap::map::IndexMap<trading_state_encoders_one::User, trading_state_encoders_one::User>>',
           'collect_seq::<&indexmap::map::IndexMap<trading_state_encoders_one::Address, trading_state_encoders_one::User>>',
           'collect_seq::<&indexmap::map::IndexMap<trading_state_encoders_one::exch::Cloid, trading_state_encoders_one::Oid>>')
# ReferenceOracle maps keyed by ReferenceOracleKey (kto, ktm, pxdg). In #115 the key goes through an out-of-line
# Compound::serialize_element with the key match inlined into it; that happens when the key Serialize impl is a
# hand-written #[inline] fn (rustc then emits a local copy in the serde_json unit). The derive gives a shared out-of-line
# key serialize and an inlined element: 1851 bytes against 1864 in #115.
ORACLE = 'collect_seq::<trading_state_encoders_one::l1_map::Iter<trading_state_encoders_one::oracle_hip3::ReferenceOracleKey, '
ORACLE_STARTS = 0x2533cd0, 0x503d570, 0x2546240, 0x258c8b0, 0x50495f0, 0x501b430
ROK_OLD = '''#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    #[serde(rename = "s")]
    Special(SpecialRefOracleKey),
    #[serde(rename = "p")]
    Perp(exch::Perp, OracleKind),
}
'''
ROK_NEW = '''#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    Special(SpecialRefOracleKey),
    Perp(exch::Perp, OracleKind),
}

impl serde::Serialize for ReferenceOracleKey {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTupleVariant;
        match *self {
            ReferenceOracleKey::Special(ref k) => s.serialize_newtype_variant("ReferenceOracleKey", 0u32, "s", k),
            ReferenceOracleKey::Perp(ref p, ref k) => {
                let mut t = s.serialize_tuple_variant("ReferenceOracleKey", 1u32, "p", 2)?;
                t.serialize_field(p)?;
                t.serialize_field(k)?;
                t.end()
            }
        }
    }
}
'''
ZMIJ_WRITE = '<f64 as zmij::private::Sealed>::write_to_zmij_buffer'
ARM = 'Entries::Large(e) => e.next()'
TREE = '''
// Only the large-map arm calls out (#115 calls the B-tree Iter::next out of line).
#[inline(never)]
fn tree_next<'a, K, V>(iter: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    iter.next()
}
'''
# Key and value writers called by the ORACLE writers: bound to an FDE start only (not compared with a compiled body).
PAYLOAD = re.compile(re.escape('<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeTuple>::serialize_element::<&trading_state_encoders_one::oracle_hip3::ReferenceOracleKey>') + '$|<trading_state_encoders_one::(trackers::ReferenceOracleConfigChange|oracle_hip3::MedianStreamTracker<trading_state_encoders_one::Px>|small::ErrDurGuard) as serde_core::ser::Serialize>::serialize::<' + re.escape('&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>>') + '$')
COPIES = ('node115-xcopy-', 'node115-dcopy-')
COPY_SHARDS = ('research/byte-windows/exact-copies.json', 'research/byte-windows/exact-copies-differing-callees.json')
PANICS = {'core::panicking::panic_const::panic_const_add_overflow': 0x1681da0,
          'core::panicking::panic_const::panic_const_sub_overflow': 0x1681e40,
          'core::panicking::panic': 0x1680e60}
# Message of the unreachable!() arm in serde_json Compound (the RawValue state); its 40-byte length is an immediate in the code.
UNREACHABLE = b'internal error: entered unreachable code'


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def demangle(names):
    names = sorted(names)
    out = subprocess.run(['c++filt'], input='\n'.join(names) + '\n', capture_output=True, text=True, check=True).stdout.split('\n')
    return {n: re.sub(r'\[[0-9a-f]{8,}\]|: usize', '', d) for n, d in zip(names, out)}


class Object:
    def __init__(self, b):
        self.b = b
        shoff, = struct.unpack_from('<Q', b, 40)
        shnum, shstr = struct.unpack_from('<HH', b, 60)
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + 64 * i) for i in range(shnum)]
        self.names = [self.text(self.sh[shstr][4], s[0]) for s in self.sh]
        self.syms = []
        for s in self.sh:
            if s[1] == 2:
                for k in range(s[5] // 24):
                    n, info, _, shn, value, size = struct.unpack_from('<IBBHQQ', b, s[4] + 24 * k)
                    nm = self.text(self.sh[s[6]][4], n)
                    if not nm and shn < shnum:
                        nm = self.names[shn]
                    self.syms.append((nm, info & 15, shn, value, size))
        self.rela = collections.defaultdict(list)
        for r in self.sh:
            if r[1] == 4:
                for k in range(r[5] // 24):
                    off, inf, add = struct.unpack_from('<QQq', b, r[4] + 24 * k)
                    self.rela[r[7]].append((off, inf & 0xffffffff, add, inf >> 32))

    def text(self, tab, off):
        return self.b[tab + off:self.b.index(0, tab + off)].decode()

    def functions(self):
        for nm, typ, shn, value, size in self.syms:
            if typ == 2 and 0 < shn < len(self.sh) and size:
                at = self.sh[shn][4] + value
                yield nm, self.b[at:at + size], sorted((o - value, k, a, self.callee(k, a, s)) for o, k, a, s in self.rela[shn] if value <= o < value + size)

    def callee(self, kind, addend, s):
        """Symbol name of a relocation; a call through a section symbol gets its function name."""
        name, typ, shn, _, _ = self.syms[s]
        if kind == 4 and typ == 3:
            for n, t, i, v, _ in self.syms:
                if t == 2 and i == shn and v == addend + 4:
                    return n
        return name

    def location(self, name):
        """[file, line, column] of a core::panic::Location constant, or None."""
        for nm, _, shn, value, _ in self.syms:
            if nm == name and 0 < shn < len(self.sh):
                at = self.sh[shn][4] + value
                n, line, col = struct.unpack_from('<QII', self.b, at + 8)
                for o, _, a, s in self.rela[shn]:
                    if o == value:
                        _, _, sn, v, _ = self.syms[s]
                        p = self.sh[sn][4] + v + a
                        raw = self.b[p:p + n] if n < 400 else b''
                        if raw.endswith(b'.rs'):
                            return [raw.decode(), line, col]
        return None


def harness_digest():
    """One digest over the harness files the build copies (path, then bytes)."""
    h = hashlib.sha256()
    for f in sorted(q for q in HARNESS.rglob('*') if q.is_file() and 'target' not in q.parts):
        h.update(f.relative_to(HARNESS).as_posix().encode() + b'\0' + f.read_bytes())
    return h.hexdigest()


def prepare(copy, zmij=True, key_inline=True):
    """Copy the harness, point its relative path dependencies at this checkout and add the tree_next wrapper."""
    shutil.copytree(HARNESS, copy, ignore=shutil.ignore_patterns('target'))
    for m in copy.rglob('Cargo.toml'):
        origin = HARNESS / m.relative_to(copy).parent
        m.write_text(re.sub(r'path = "(\.\./\.\./[^"]+)"', lambda x: 'path = "%s"' % (origin / x[1]).resolve(), m.read_text(encoding="utf-8")), encoding="utf-8")
    top = copy / 'Cargo.toml'
    text = top.read_text(encoding="utf-8")
    require(text.count('lto = "thin"\n') == 1 and 'package.zmij' not in text, 'harness profile')
    top.write_text(text.replace('lto = "thin"\n', 'lto = "thin"\n' + (ZMIJ if zmij else '')), encoding="utf-8")
    ex = copy / 'l/src/exch.rs'
    text = ex.read_text(encoding="utf-8")
    require(text.count(SEQ_OLD) == 1, 'SeqMap serialize')
    ex.write_text(text.replace(SEQ_OLD, SEQ_NEW), encoding="utf-8")
    it = copy / 'l/src/l1_map.rs'
    text = it.read_text(encoding="utf-8")
    require(text.count(ARM) == 1, 'L1Map iterator arm')
    it.write_text(text.replace(ARM, 'Entries::Large(e) => tree_next(e)') + TREE, encoding="utf-8")
    oh = copy / 'l/src/oracle_hip3.rs'
    text = oh.read_text(encoding="utf-8")
    require(text.count(ROK_OLD) == 1, 'ReferenceOracleKey derive')
    if key_inline:
        oh.write_text(text.replace(ROK_OLD, ROK_NEW), encoding="utf-8")


def build(out, zmij=True, key_inline=True):
    require(not out.exists(), 'build directory must not exist')
    prepare(out / 'harness', zmij, key_inline)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / 'target'), CARGO_INCREMENTAL='0', CARGO_PROFILE_RELEASE_CODEGEN_UNITS=UNITS,
               RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', 'x86_64-unknown-linux-gnu',
                    '--manifest-path', str(out / 'harness/Cargo.toml'), '-p', 'trading_state_encoders', '--bin', CRATE], env=env, check=True)
    out = out / 'target/x86_64-unknown-linux-gnu'
    objects = [Object(b) for b in (p.read_bytes() for p in sorted(out.glob('release/deps/*.rcgu.o'))) if b[:4] == b'\x7fELF']
    funcs, locs = {}, {}
    for o in objects:
        for nm, body, rels in o.functions():
            funcs[nm] = (body, rels)
            for _, kind, _, s in rels:
                if kind == 2 and s not in locs and 'anon' in s:
                    for q in [o] + objects:
                        loc = q.location(s)
                        if loc:
                            locs[s] = loc
                            break
    dem = demangle(set(funcs) | {r[3] for _, rels in funcs.values() for r in rels})
    top = [n for n in funcs if any('PrettyFormatter> as serde_core::ser::Serializer>::' + w in dem[n] for w in (NESTED, PREMIUMS, ORACLE) + SEQMAPS)]
    # A wrapper that is only a jump to another function stands for that function.
    final = {}
    for n, (body, rels) in funcs.items():
        if len(body) == 5 and body[0] == 0xe9 and len(rels) == 1 and rels[0][3] in funcs:
            final[n] = rels[0][3]
    for n in top:
        funcs[n] = (funcs[n][0], [(o, k, a, final.get(s, s)) for o, k, a, s in funcs[n][1]])
    need = set(top) | {r[3] for n in top for r in funcs[n][1] if r[3] in funcs}
    blob, recs = b'', []
    for n in sorted(need, key=lambda n: (dem[n], digest(funcs[n][0]))):
        body, rels = funcs[n]
        rows = []
        for o, k, a, s in rels:
            row = {'offset': o, 'kind': k, 'width': 4, 'addend': a, 'symbol': 'Location' if s in locs else 'anonymous constant' if 'anon.' in s else dem[s]}
            if s in locs:
                row['location'] = [re.sub(r'^.*/(?=serde_json-)', '', locs[s][0])] + locs[s][1:]
            rows.append(row)
        if any(c['name'] == dem[n] and c['sha256'] == digest(body) and c['relocations'] == rows for c in recs):
            continue
        recs.append({'name': dem[n], 'writer': n in top, 'offset': len(blob), 'length': len(body), 'sha256': digest(body), 'relocations': rows})
        blob += body
    rustc = subprocess.run(['rustc', '+1.95.0', '-vV'], capture_output=True, text=True, check=True).stdout.split('\n')
    meta = {'rustc': [l for l in rustc if l.startswith(('rustc', 'commit-hash', 'LLVM'))],
            'harness': HARNESS.relative_to(ROOT).as_posix(), 'harness_sha256': harness_digest(), 'codegen_units': UNITS,
            'bodies': recs}
    return blob, (json.dumps(meta, indent=1) + '\n').encode()


class Target:
    def __init__(self):
        self.b = b = ELF.read_bytes()
        require(digest(b) == SHA, 'target digest')
        shoff, = struct.unpack_from('<Q', b, 40)
        shnum, shstr = struct.unpack_from('<HH', b, 60)
        sh = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + 64 * i) for i in range(shnum)]
        self.load = [(s[3], s[4], s[5]) for s in sh if s[3] and s[1] != 8]
        names = {b[sh[shstr][4] + s[0]:b.index(0, sh[shstr][4] + s[0])]: s for s in sh}
        dynsym, dynstr, rela = names[b'.dynsym'], names[b'.dynstr'], names[b'.rela.dyn']
        self.rela = {}
        for k in range(rela[5] // 24):
            off, inf, add = struct.unpack_from('<QQq', b, rela[4] + 24 * k)
            self.rela[off] = (inf & 0xffffffff, inf >> 32, add)
        self.dyn = lambda i: b[dynstr[4] + struct.unpack_from('<I', b, dynsym[4] + 24 * i)[0]:][:80].split(b'\0', 1)[0].decode()
        sys.path.insert(0, str(ROOT / 'tools'))
        from fde_extents import fde_extents
        self.fde = {f['start']: f['end'] for f in fde_extents(b)[1] if f['section'] == '.text'}

    def read(self, va, n):
        for a, o, size in self.load:
            if a <= va and va + n <= a + size:
                return self.b[o + va - a:o + va - a + n]
        raise ValueError('unmapped %#x' % va)

    def dest(self, va, r):
        return va + r['offset'] + struct.unpack('<i', self.read(va + r['offset'], 4))[0] - r['addend']

    def location(self, va):
        kind, _, p = self.rela.get(va, (0, 0, 0))
        if kind != 8:
            return None
        n, line, col = struct.unpack('<QII', self.read(va + 8, 16))
        return [self.read(p, n).decode('utf-8', 'replace'), line, col] if n < 400 else None


def strip(c):
    return [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in c['relocations']]


def node_offsets(body):
    """Displacements of movzx r32, word [reg + disp]: the len and parent_idx fields of a B-tree node."""
    out = set()
    for i in range(len(body) - 7):
        if body[i] == 0x0f and body[i + 1] == 0xb7 and body[i + 2] & 7 != 4:
            if body[i + 2] >> 6 == 2:
                out.add(struct.unpack_from('<I', body, i + 3)[0])
            elif body[i + 2] >> 6 == 1:
                out.add(body[i + 3])
    return sorted(out)


def bind(t, start, body, code, index, registered):
    """Resolve every relocation of one window. Returns (bindings, failures)."""
    rows, bad = [], []
    for r in body['relocations']:
        d = t.dest(start, r)
        sym, ok, bound = r['symbol'], False, None
        if r['kind'] == 9:
            kind, dyn, add = t.rela.get(d, (0, 0, 0))
            if sym == ZMIJ_WRITE:
                w = registered.get(add) if kind == 8 else None
                c = index[sym][0] if index.get(sym) else None
                ok = bool(w and c) and 'write_to_zmij_buffer' in w['label'] and t.fde.get(add) == add + c['length'] and compare(code(c), t.read(add, c['length']), strip(c))['relocation_qualified']
                bound = 'RELATIVE %#x, registered %s, equals compiled callee' % (add, w['id'] if w else None)
            elif sym == 'memcpy':
                ok = kind == 6 and t.dyn(dyn) == 'memcpy'
                bound = 'GLOB_DAT memcpy'
            else:
                ok = kind == 8 and PANICS.get(sym) == add
                bound = 'RELATIVE %#x' % add
        elif r['kind'] == 2 and 'location' in r:
            bound = t.location(d)
            ok = bool(bound) and 'serde_json' in bound[0] and bound[0].endswith('/src/ser.rs') and bound[1:] == r['location'][1:]
        elif r['kind'] == 2 and sym == 'anonymous constant':
            ok = t.read(d, len(UNREACHABLE)) == UNREACHABLE
            bound = 'unreachable!() message' if ok else None
        elif r['kind'] == 4 and PAYLOAD.match(sym):
            ok = d in t.fde
            bound = 'payload writer (not identified)'
        elif r['kind'] == 4 and '::serialize_raw::<' in sym:
            w = registered.get(d)
            ok = bool(w) and 'serialize_raw' in w['label']
            bound = 'registered ' + w['id'] if w else None
        elif r['kind'] == 4 and sym.startswith('<alloc::collections::btree::map::Iter<'):
            w = registered.get(d)
            want = node_offsets(code(index[sym][0]))
            ok = bool(w) and ('btree::map::Iter<' in w['label'] or 'btree..map..Iter' in w['label']) and len(want) == 2 and want == node_offsets(t.read(d, t.fde[d] - d))
            bound = 'registered %s node offsets %s' % (w['id'] if w else None, want)
        elif r['kind'] == 4:
            for c in index[sym]:
                if t.fde.get(d, d) - d == c['length'] and compare(code(c), t.read(d, c['length']), strip(c))['relocation_qualified']:
                    ok, bound = True, 'callee equals compiled callee'
                    break
        rows.append({'offset': r['offset'], 'symbol': sym, 'va': hex(d), 'bound': bound})
        if not ok:
            bad.append(rows[-1])
    return rows, bad


def match():
    t = Target()
    blob = (HERE / 'bodies.bin').read_bytes()
    bodies = json.loads((HERE / 'bodies.json').read_text(encoding="utf-8"))['bodies']
    code = lambda c: blob[c['offset']:c['offset'] + c['length']]
    index = collections.defaultdict(list)
    for c in bodies:
        index[c['name']].append(c)
    live = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)]
    registered = {w['start']: w for w in live}
    records, rejected = [], []
    old = HERE / 'windows.json'
    earlier = {r['start']: r.get('replaces', []) for r in json.loads(old.read_text(encoding="utf-8"))['records']} if old.exists() else {}
    for start in (int(s, 16) for s in json.loads((HERE / 'targets.json').read_text(encoding="utf-8"))['starts']):
        end = t.fde[start]
        target, seen = t.read(start, end - start), []
        for c in bodies:
            if c['writer'] and c['length'] == end - start:
                res = compare(code(c), target, strip(c))
                if res['relocation_qualified']:
                    seen.append((c, res) + bind(t, start, c, code, index, registered))
        good = [s for s in seen if not s[3]]
        if not good:
            rejected.append({'start': hex(start), 'reason': 'relocation binding' if seen else 'no compiled body',
                             'failures': [{'body': s[0]['name'], 'fields': s[3]} for s in seen]})
            continue
        # Checked after the match, so the record of unmatched starts does not depend on other packets.
        # A copy entry (an earlier source window's body reused at this extent) gives way to this compiled body.
        hit = next((w['id'] for w in live if w['start'] < end and start < w['end'] and not w['id'].startswith(COPIES)), None)
        if hit:
            rejected.append({'start': hex(start), 'reason': 'matched, already registered', 'window': hit})
            continue
        c, res, rows, _ = good[0]
        # Once registered, the replaced copy entries are gone; keep the ids recorded at registration.
        replaces = [w['id'] for w in live if w['start'] < end and start < w['end']] or earlier.get(start, [])
        records.append({'id': PREFIX + '%x' % start, 'start': start, 'end': end, 'body': c['name'], 'replaces': replaces,
                        'equivalent_bodies': [s[0]['name'] for s in good[1:]],
                        'source_offset': c['offset'], 'source_body_sha256': c['sha256'], 'target_body_sha256': digest(target),
                        'comparison': {k: res[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                                                           'equal_non_relocation_bytes', 'raw_equal', 'relocation_qualified')},
                        'relocations': strip(c), 'bindings': rows})
    kinds = collections.Counter(b['bound'].split(' (')[0].split(' 0x')[0].split(' node115')[0].split(' None')[0] if isinstance(b['bound'], str) else 'Location'
                                for r in records for b in r['bindings'])
    summary = {'targets': len(records) + len(rejected), 'windows': len(records), 'bytes': sum(r['end'] - r['start'] for r in records),
               'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
               'non_relocation_bytes': sum(r['comparison']['non_relocation_bytes'] for r in records),
               'distinct_bodies': len({r['source_body_sha256'] for r in records}),
               'relocations': sum(len(r['relocations']) for r in records), 'bindings': dict(sorted(kinds.items())), 'rejected': len(rejected)}
    doc = {'schema_version': 1, 'work_item': 'RE-002', 'target_sha256': SHA, 'captured_binary_executed': False,
           'summary': summary, 'records': records, 'rejected': rejected}
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(json.dumps(summary, indent=1))
    for r in rejected:
        print('rejected', r['start'], r['reason'])
    return records, blob


def short(name):
    s = name[name.index('collect_seq::<') + 14:-1]
    for p in (CRATE + '::', 'alloc::vec::', 'alloc::string::', 'core::num::nonzero::', 'core::option::'):
        s = s.replace(p, '')
    return s


def shape(name):
    if ORACLE in name:
        return 'ReferenceOracleKey map, key Serialize #[inline]'
    return 'nested L1Map' if NESTED in name else 'L1Map of f64 vectors' if PREMIUMS in name else 'SeqMap by reference'


def register(records, blob):
    ev, ws = REL + '/windows.json', []
    for i, r in enumerate(records):
        n = r['end'] - r['start']
        m = lambda x: re.sub(r'<book::(Perp|Spot)Market>', '<M>', short(x))
        same = sorted({m(e) for e in r['equivalent_bodies']} - {m(r['body'])})
        ws.append({'id': r['id'], 'label': 'serde_json 1.0.154 Serializer<&mut Vec<u8>, PrettyFormatter>::collect_seq::<%s> [%s; types of the RE-002 trading-state harness] (%#x)' % (re.sub(r'<book::(Perp|Spot)Market>', '<M>', short(r['body'])), shape(r['body']) + ''.join('; same bytes as ' + x for x in same), r['start']),
                   'component': 'foundation', 'dependency': 'vendored-crates', 'target': 'node115', 'start': r['start'], 'end': r['end'],
                   'target_body_sha256': r['target_body_sha256'],
                   'source': {'path': REL + '/bodies.bin', 'encoding': 'binary', 'offset': r['source_offset'], 'length': n, 'body_sha256': r['source_body_sha256']},
                   'source_kind': 'rustc 1.95.0 compiler object (RE-002 trading-state harness with an out-of-line B-tree next)',
                   'boundary_basis': 'Complete .eh_frame .text FDE',
                   'evidence': ev, 'relocations': {'path': ev, 'pointer': ['records', i, 'relocations']}})
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': ws}, separators=(',', ':')) + '\n', encoding="utf-8")
    gone = {i for r in records for i in r['replaces']}
    for name in COPY_SHARDS:
        f = ROOT / name
        raw = f.read_text(encoding="utf-8")
        doc = json.loads(raw)
        require(json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n' == raw, name + ' format')
        doc['windows'] = [w for w in doc['windows'] if w['id'] not in gone]
        f.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    path = ROOT / 'research/byte-windows.json'
    reg = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    reg['evidence_sha256'][ev] = digest((HERE / 'windows.json').read_bytes())
    reg['evidence_sha256'][REL + '/bodies.bin'] = digest(blob)
    path.write_text(json.dumps(reg, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    print('registered', len(ws), SHARD)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--build', type=Path)
    cli.add_argument('--check', type=Path)
    cli.add_argument('--probe-default-zmij', type=Path, help='negative control: build without the zmij profile entry')
    cli.add_argument('--probe-derive-key', type=Path, help='negative control: build with the derived ReferenceOracleKey Serialize')
    cli.add_argument('--match', action='store_true')
    cli.add_argument('--register', action='store_true')
    a = cli.parse_args()
    if a.build or a.check:
        blob, meta = build((a.build or a.check).resolve())
        if a.build:
            (HERE / 'bodies.bin').write_bytes(blob)
            (HERE / 'bodies.json').write_bytes(meta)
        else:
            require((HERE / 'bodies.bin').read_bytes() == blob and (HERE / 'bodies.json').read_bytes() == meta, 'rebuild differs')
        print('bodies.bin', len(blob), digest(blob))
        print('bodies.json', digest(meta))
    if a.probe_default_zmij:
        blob, meta = build(a.probe_default_zmij.resolve(), zmij=False)
        t = Target()
        for c in json.loads(meta)['bodies']:
            if c['writer'] and 'Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::Serializer>::' + PREMIUMS in c['name']:
                body = blob[c['offset']:c['offset'] + c['length']]
                for start in (0x25303e0, 0x500af80):
                    if len(body) != t.fde[start] - start:
                        print('default zmij split: %#x target %d bytes, compiled %d bytes' % (start, t.fde[start] - start, len(body)))
                        continue
                    res = compare(body, t.read(start, t.fde[start] - start), strip(c))
                    print('default zmij split: %#x target %d bytes, compiled %d bytes, relocation_qualified %s, equal outside relocations %d of %d' % (
                        start, t.fde[start] - start, len(body), res['relocation_qualified'], res['equal_non_relocation_bytes'], res['non_relocation_bytes']))
                print('zmij callees:', sorted({r['symbol'] for r in c['relocations'] if 'zmij' in r['symbol']}))
    if a.probe_derive_key:
        blob, meta = build(a.probe_derive_key.resolve(), key_inline=False)
        t = Target()
        for c in json.loads(meta)['bodies']:
            if c['writer'] and ORACLE in c['name']:
                body = blob[c['offset']:c['offset'] + c['length']]
                hits = [s for s in ORACLE_STARTS if t.fde[s] - s == len(body) and compare(body, t.read(s, len(body)), strip(c))['relocation_qualified']]
                print('derived key: %s compiled %d bytes, targets 1864, equal outside relocations at %s' % (short(c['name']), len(body), [hex(h) for h in hits]))
    if a.match or a.register:
        records, blob = match()
        if a.register:
            register(records, blob)


if __name__ == '__main__':
    main()
