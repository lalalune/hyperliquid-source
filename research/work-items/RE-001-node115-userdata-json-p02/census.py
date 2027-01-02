#!/usr/bin/env python3
"""Compare post-ThinLTO harness functions with complete #115 unwind ranges and check what every masked field refers to.

census.py --write OBJDIR [--plan plan.json]   select uncovered windows, write bodies.bin and census.json
census.py --verify [--rebuild OBJDIR]         recheck the saved packet (optionally against fresh objects)
census.py --packet DIR ...                    work on another packet directory with its own plan.json

Fork of RE-001-node115-foundation-p07-json-state-readers/census.py. Added: a visitor method that carries no name text
(a derived visit_seq whose fields all default) is attributed to its record when every direct call to its start in #115
comes from a window this census selected for the same record (rule "sole-caller", callers listed in census.json).
"""
import argparse, bisect, collections, glob, hashlib, json, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402
from elftools.elf.relocation import RelocationSection  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC = (2, 4)
GOT = (9, 41, 42)
TLS_IE = 22                                  # R_X86_64_GOTTPOFF, relaxed to local exec by the target linker
MIN_BYTES = 96
MIN_UNMASKED = 64


class Target:
    def __init__(self):
        path = ROOT / 'artifacts/node/115/hl-node'
        self.raw = path.read_bytes()
        if not (hashlib.sha256(self.raw).hexdigest() == SHA):
            raise AssertionError('wrong target')
        with path.open('rb') as f:
            elf = ELFFile(f)
            self.sec = {s.name: (s['sh_addr'], s['sh_offset'], s['sh_size'], s['sh_type']) for s in elf.iter_sections()}
        o, n = self.sec['.rela.dyn'][1:3]
        self.rel = {}
        for q in range(o, o + n, 24):
            a, i, d = struct.unpack_from('<QQq', self.raw, q)
            if i & 0xffffffff == 8:
                self.rel[a] = d
        self.fde = self._fdes()
        self.starts = sorted(self.fde)
        self.bylen = collections.defaultdict(list)
        for a, e in self.fde.items():
            self.bylen[e - a].append(a)

    def _fdes(self):
        h, eh = self.sec['.eh_frame_hdr'], self.sec['.eh_frame']
        text = self.sec['.text']
        b = self.raw[h[1]:h[1] + h[2]]
        out = {}
        for i in range(struct.unpack_from('<I', b, 8)[0]):
            a, f = struct.unpack_from('<ii', b, 12 + 8 * i)
            a += h[0]
            size = struct.unpack_from('<I', self.raw, f + h[0] - eh[0] + eh[1] + 12)[0]
            if text[0] <= a < text[0] + text[2]:
                out[a] = a + size
        return out

    def read(self, a, n):
        for name, (va, off, size, kind) in self.sec.items():
            if va and va <= a < va + size and kind != 8:
                return self.raw[off + a - va:off + min(a - va + n, size)]
        return b''


class Obj:
    """One relocatable object: functions, their relocations, and the data those relocations name."""

    def __init__(self, path):
        f = open(path, 'rb')
        e = ELFFile(f)
        self.sections = list(e.iter_sections())
        self.st = e.get_section_by_name('.symtab')
        self.relocs = collections.defaultdict(dict)
        self.funcs = []
        if not self.st:
            return
        syms = list(self.st.iter_symbols())
        for s in self.sections:
            if isinstance(s, RelocationSection):
                for r in s.iter_relocations():
                    self.relocs[s['sh_info']][r['r_offset']] = (r['r_info_type'], syms[r['r_info_sym']], r['r_addend'])
        self.data = {}
        for s in syms:
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] and isinstance(s['st_shndx'], int):
                i, o, n = s['st_shndx'], s['st_value'], s['st_size']
                body = self.bytes(i)[o:o + n]
                rel = sorted((x - o, *r) for x, r in self.relocs[i].items() if o <= x < o + n)
                self.funcs.append((s.name, body, rel, i, o))

    def bytes(self, i):
        if i not in self.data:
            s = self.sections[i]
            self.data[i] = b'\0' * s['sh_size'] if s['sh_type'] == 'SHT_NOBITS' else s.data()
        return self.data[i]

    def referent(self, sym, addend):
        """(section index, offset, size) of a defined symbol, else None"""
        i = sym['st_shndx']
        if not isinstance(i, int):
            return None
        size = sym['st_size'] if sym['st_info']['type'] != 'STT_SECTION' else 0
        return i, sym['st_value'] + addend, size


def operand_check(t, obj, fn, start):
    """Classify each relocated field. Returns (counts, mismatches, equal constant data)."""
    name, body, rel, isec, ioff = fn
    c = collections.Counter()
    bad, text = [], []
    for off, kind, sym, addend in rel:
        field = struct.unpack('<i', t.read(start + off, 4))[0]
        if kind == TLS_IE:                      # thread-pointer offset of a thread-local variable
            c['tls-offset'] += 1
            if field >= 0:
                bad.append((off, 'not a thread-local offset'))
            continue
        dest = start + off + 4 + field
        tail = -4 - addend                      # immediate bytes after the field
        if kind in GOT:
            slot = dest + tail
            dest = t.rel.get(slot)
            if dest is None:
                c['got-external'] += 1
                continue
            c['got-function' if dest in t.fde else 'got-other'] += 1
            if dest not in t.fde and sym['st_info']['type'] == 'STT_FUNC':
                bad.append((off, 'got'))
            continue
        ref = obj.referent(sym, addend + 4)
        if ref is None:
            if dest in t.fde:
                c['function'] += 1
            else:
                c['plt-or-data'] += 1
            continue
        i, o, size = ref
        s = obj.sections[i]
        if s['sh_flags'] & 4:
            if dest in t.fde:
                c['function'] += 1
            elif start <= dest < start + len(body):
                c['self'] += 1
            else:
                bad.append((off, 'code target is not a function start'))
            continue
        if i in obj.relocs and s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS' and s.name.startswith('.rodata') and not s['sh_flags'] & 1:
            rows = sorted((x, r) for x, r in obj.relocs[i].items() if x >= o)
            good = n = 0
            for x, (k2, s2, a2) in rows:         # jump table: label-relative 32-bit arms
                if k2 != 2 or s2['st_shndx'] != isec or x != o + 4 * n:
                    break
                label = s2['st_value'] + a2 - (x - o) - ioff
                if not 0 <= label < len(body):
                    break
                have = struct.unpack('<i', t.read(dest + 4 * n, 4))[0] + dest - start
                good += have == label
                n += 1
            c['jump-table'] += 1
            if not n or good != n:
                bad.append((off, f'jump table {good}/{n}'))
            continue
        data = obj.bytes(i)
        if s['sh_flags'] & 1 or i in obj.relocs:
            c['relocated-data'] += 1             # vtables, Locations, &str tables: target must be relocated data too
            text += expecting(t, dest)
            if t.sec['.data.rel.ro'][0] <= dest < sum(t.sec['.data.rel.ro'][0:3:2]) or dest in t.rel:
                continue
            bad.append((off, 'relocated data'))
            continue
        if not size:
            size = len(data) - o
            if s['sh_flags'] & 0x20:             # string pool: compare to the NUL
                size = data.index(b'\0', o) - o
            elif s['sh_flags'] & 0x10:           # merged constants: one entry
                size = s['sh_entsize'] - o % s['sh_entsize']
        want = data[o:o + size]
        c['constant'] += 1
        if t.read(dest, len(want)) != want:
            bad.append((off, 'constant ' + want[:24].hex()))
        else:
            text.append(want)
    return c, bad, text


def expecting(t, vtable):
    """Strings loaded by the first trait method of a target vtable (a visitor's `expecting` text)."""
    fn = t.rel.get(vtable + 24)
    if fn not in t.fde or t.fde[fn] - fn > 400:
        return []
    ro, out = t.sec['.rodata'], []
    code = t.read(fn, t.fde[fn] - fn)
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x35\x3d](....)', code, re.S):
        at = fn + m.end() + struct.unpack('<i', m[1])[0]
        if ro[0] <= at < ro[0] + ro[2] - 64:
            out.append(t.read(at, 64))
    return out


def helper_texts(t, fn, start):
    """`expecting` texts behind the error helpers a target reader calls: each names the record being read."""
    out, ro = [], t.sec['.data.rel.ro']
    for o, k, _, _ in fn[2]:
        if k not in PC or t.read(start + o - 1, 1) not in (b'\xe8', b'\xe9'):
            continue
        h = start + o + 4 + struct.unpack('<i', t.read(start + o, 4))[0]
        if h not in t.fde or not 60 <= t.fde[h] - h <= 180:
            continue
        for m in re.finditer(rb'\x48\x8d[\x05\x0d\x15\x35\x3d](....)', t.read(h, t.fde[h] - h), re.S):
            at = h + m.end() + struct.unpack('<i', m[1])[0]
            if ro[0] <= at < ro[0] + ro[2]:
                out += [x for x in expecting(t, at) if x.startswith((b'struct ', b'tuple ', b'enum '))]
    return out


def rows_for(fn):
    return [{'offset': o, 'type': k, 'addend': a, 'symbol': s.name or 'section', **({'relaxation': 'gottpoff-ie-le'} if k == TLS_IE else {})}
            for o, k, s, a in fn[2]]


def demangle(names):
    out = subprocess.run(['c++filt'], input='\n'.join(names), capture_output=True, text=True, check=True).stdout
    return [re.sub(r'\[[0-9a-f]{1,16}\]', '', x) for x in out.split('\n')]


def objects(objdir, crate):
    out = []
    for d in str(objdir).split(','):
        for pat in (
            f'{d}/*.{crate}-*.rcgu.o.rcgu.o',
            f'{d}/*.serde_json-*.rcgu.o.rcgu.o',
            f'{d}/*.serde_core-*.rcgu.o.rcgu.o',
            f'{d}/*.serde-*.rcgu.o.rcgu.o',
            f'{d}/*.indexmap-*.rcgu.o.rcgu.o',
            f'{d}/*.hashbrown-*.rcgu.o.rcgu.o',
        ):
            out.extend(sorted(glob.glob(pat)))
    return [Path(p) for p in out]


def candidates(t, objdir, crate, wanted):
    """Every (function, target start) pair with a wanted start that is equal outside the recorded fields."""
    seen, bylen = {}, collections.defaultdict(list)
    for a in wanted:
        bylen[t.fde[a] - a].append(a)
    for p in objects(objdir, crate):
        obj = Obj(p)
        for fn in obj.funcs:
            name, body, rel = fn[:3]
            if len(body) < MIN_BYTES or any(k not in PC + GOT + (TLS_IE,) for _, k, _, _ in rel):
                continue
            if len(body) not in bylen:
                continue
            masked = {o + i for o, k, *_ in rel for i in range(-3 if k == TLS_IE else 0, 4)}
            if len(body) - len(masked) < MIN_UNMASKED:
                continue
            key = bytes(0 if i in masked else x for i, x in enumerate(body))
            for a in bylen.get(len(body), ()):
                b = bytearray(t.read(a, len(body)))
                if any(k == TLS_IE and not byte_progress.relaxation_bytes(body, bytes(b), o, k, 'gottpoff-ie-le') for o, k, *_ in rel):
                    continue
                for i in masked:
                    b[i] = 0
                if b == key:
                    seen.setdefault(a, []).append((obj, fn))
    return seen


def attribution(symbol, plan, text, body=b''):
    """(component, dependency). First-party credit needs the record's own names in the operands or error texts."""
    for item in plan['records']:
        if re.search(r'\b' + item['type'] + r'(<_(, _)*>)? as serde_core::de::Deserialize>', symbol) \
                and any(n.encode() in x or (len(x) == 16 and x.rstrip(b'\0') and x.rstrip(b'\0') in n.encode())
                        for n in item['names'] for x in text):
            return item['component'], None
    head = re.sub(r'^[<&]*(mut )?', '', symbol)
    for prefix, dep in (('core::', 'rust-core'), ('alloc::', 'rust-alloc'), ('std::', 'rust-std')):
        if head.startswith(prefix):
            return 'foundation', dep
    for item in plan['records']:             # visitor methods written by hand: named by their `expecting` text
        if item.get('visitor') and re.match(r'<+' + plan['crate'] + r'::([a-z_]+::)*' + item['type'] + r' as ', symbol):
            return (item['component'], None) if any(n.encode() in x for n in item['names'] for x in text) else (None, None)
    if re.match(r'(serde_json|rmp_serde|serde_core|serde|rmp|indexmap|hashbrown)::', head) or ' as serde_core::de::Visitor>::visit_' in symbol \
            and re.search(r'deserialize::__(Field)?Visitor as serde_core::de::Visitor>::visit_(?!seq|map)', symbol):
        return 'foundation', 'vendored-crates'
    if re.search(r'^<+' + plan['crate'] + r'::([a-z_]+::)*L1Map<', symbol) \
            and any(b'duplicate key' in x or x.startswith(b'duplicate') for x in text):
        return 'foundation', None
    # the sequence-map visitor writes "duplicate key" with two overlapping eight-byte immediates
    if re.search(r'::SeqMap<.* as serde_core::de::Visitor>::visit_seq', symbol) and b'duplicat' in body and b'cate key' in body:
        return 'foundation', None
    return None, None


def occupied():
    reg = byte_progress.load_registry(ROOT)
    own = json.loads((HERE / 'plan.json').read_text())['prefix']
    iv = sorted((w['start'], w['end']) for w in reg['windows'] if not w['id'].startswith(own))
    starts = [a for a, _ in iv]

    def hit(a, e):
        i = bisect.bisect_left(starts, e)
        return any(y > a for _, y in iv[max(0, i - 2):i])
    return hit


def add(t, a, fn, counts, comp, dep, names, pool, where, windows, how):
    body = fn[1]
    if body not in where:
        where[body] = len(pool)
        pool += body
    target = t.read(a, len(body))
    result = byte_progress.compare(body, target, rows_for(fn))
    if not (result['relocation_qualified']):
        raise AssertionError()
    w = {'start': a, 'end': t.fde[a], 'component': comp, 'dependency': dep,
         'symbol': names[fn[0]][:400], 'offset': where[body],
         'body_sha256': hashlib.sha256(body).hexdigest(),
         'target_body_sha256': hashlib.sha256(target).hexdigest(),
         'raw_equal_bytes': result['raw_equal_bytes'], 'operands': dict(sorted(counts.items())),
         'relocations': [{k: v for k, v in r.items() if k != 'symbol'} for r in rows_for(fn)]}
    if how:
        w['attribution'] = how
    windows.append(w)


def callers_of(t, a):
    """Every direct call or jump (e8/e9 rel32) in #115 .text whose destination is a."""
    va, off, size, _ = t.sec['.text']
    tx, out = t.raw[off:off + size], []
    for m in re.finditer(rb'[\xe8\xe9]', tx):
        i = m.start()
        if i + 5 <= len(tx) and va + i + 5 + struct.unpack_from('<i', tx, i + 1)[0] == a:
            out.append(va + i)
    return out


def by_caller(t, a, cands, names, plan, windows):
    """(fn, counts, component, callers) for a record's visit_seq whose every #115 caller lies in a selected window of that record."""
    callers = callers_of(t, a)
    for obj, fn in cands:
        counts, bad, _ = operand_check(t, obj, fn, a)
        if bad or not callers:
            continue
        for item in plan['records']:
            pat = r'\b' + item['type'] + r'(<_(, _)*>)? as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq'
            if not re.search(pat, names[fn[0]]):
                continue
            own = [w for w in windows if w['component'] == item['component'] and w['dependency'] is None
                   and re.search(r'\b' + item['type'] + r'(<_(, _)*>)? as serde_core::de::Deserialize>', w['symbol'])]
            if all(any(w['start'] <= c < w['end'] for w in own) for c in callers):
                return fn, counts, item['component'], [hex(c) for c in callers]
    return None


def write(objdir):
    t = Target()
    plan = json.loads((HERE / 'plan.json').read_text())
    crate = plan['crate']
    hit = occupied()
    pool, windows, where, rejected = bytearray(), [], {}, collections.Counter()
    free = [a for a in t.starts if not hit(a, t.fde[a])]
    if plan.get("only"):                    # restrict to the listed starts of this part
        only = {int(x, 16) for x in plan["only"]}
        free = [a for a in free if a in only]
    found = candidates(t, objdir, crate, free)
    flat = [(a, o, f) for a in sorted(found) for o, f in found[a]]
    names = dict(zip([f[0] for _, _, f in flat], demangle([f[0] for _, _, f in flat])))
    late = []
    for a in sorted(found) + [None]:
        if a is None:                       # second pass: visitor methods named only by their callers
            for a in late:
                hit_ = by_caller(t, a, found[a], names, plan, windows)
                if hit_ is None:
                    rejected['operand or attribution check'] += 1
                    continue
                fn, counts, comp, callers = hit_
                add(t, a, fn, counts, comp, None, names, pool, where, windows, {'rule': 'sole-caller', 'callers': callers})
            break
        best = None
        for obj, fn in found[a]:
            counts, bad, text = operand_check(t, obj, fn, a)
            if bad:
                continue
            comp, dep = attribution(names[fn[0]], plan, text + helper_texts(t, fn, a), fn[1])
            if comp and (best is None or (dep is None and best[3] is not None)):
                best = (fn, counts, comp, dep)
        if best is None:
            late.append(a)
            continue
        fn, counts, comp, dep = best
        add(t, a, fn, counts, comp, dep, names, pool, where, windows, None)
    windows.sort(key=lambda w: w['start'])
    (HERE / 'bodies.bin').write_bytes(pool)
    total = sum(w['end'] - w['start'] for w in windows)
    doc = {'target_sha256': SHA, 'crate': crate, 'windows_total': len(windows), 'bytes_total': total,
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(where),
           'not_selected': dict(rejected), 'windows': windows}
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    for key in sorted({(w['component'], w['dependency'] or '') for w in windows}):
        ws = [w for w in windows if (w['component'], w['dependency'] or '') == key]
        print(key, len(ws), sum(w['end'] - w['start'] for w in ws))
    print('windows', len(windows), 'bytes', total, dict(rejected))


def register():
    """Write a dedicated byte-window shard for this packet and pin its evidence digests."""
    plan, doc = json.loads((HERE / 'plan.json').read_text()), json.loads((HERE / 'census.json').read_text())
    rel = HERE.relative_to(ROOT).as_posix()
    shard_rel = plan['shard']
    index_path = ROOT / 'research/byte-windows.json'
    index = json.loads(index_path.read_text())

    def dump(path, value):
        path.write_text(json.dumps(value, separators=(',', ':')) + '\n', encoding='utf-8')

    rows = []
    for i, w in enumerate(doc['windows']):
        row = {
            'id': f"{plan['prefix']}{w['start']:x}",
            'label': f"{w['symbol'][:180]} (0x{w['start']:x})",
            'component': w['component'],
        }
        if w['dependency']:
            row['dependency'] = w['dependency']
        row.update(
            target='node115',
            start=w['start'],
            end=w['end'],
            target_body_sha256=w['target_body_sha256'],
            source={
                'path': rel + '/bodies.bin',
                'encoding': 'binary',
                'offset': w['offset'],
                'length': w['end'] - w['start'],
                'body_sha256': w['body_sha256'],
            },
            source_kind='first-party clean-room rebuild' if not w['dependency'] else 'sysroot and published-crate rebuild',
            boundary_basis='Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
            evidence=rel + '/census.json',
            relocations={'path': rel + '/census.json', 'pointer': ['windows', i, 'relocations']},
        )
        rows.append(row)
    dump(ROOT / shard_rel, {'schema_version': 1, 'windows': rows})
    if shard_rel not in index['shards']:
        index['shards'].append(shard_rel)
        index['shards'].sort()
    for name in ('bodies.bin', 'census.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    index['evidence_sha256'] = dict(sorted(index['evidence_sha256'].items()))
    dump(index_path, index)
    print('registered', shard_rel, len(rows), 'windows')


def verify(objdir=None):
    t = Target()
    doc = json.loads((HERE / 'census.json').read_text())
    pool = (HERE / 'bodies.bin').read_bytes()
    last = 0
    for w in doc['windows']:
        a, e = w['start'], w['end']
        if not (t.fde.get(a) == e and a >= last):
            raise AssertionError(hex(a))
        last = e
        body, target = pool[w['offset']:w['offset'] + e - a], t.read(a, e - a)
        if not (hashlib.sha256(body).hexdigest() == w['body_sha256']):
            raise AssertionError(hex(a))
        if not (hashlib.sha256(target).hexdigest() == w['target_body_sha256']):
            raise AssertionError(hex(a))
        r = byte_progress.compare(body, target, w['relocations'])
        if not (r['relocation_qualified'] and r['raw_equal_bytes'] == w['raw_equal_bytes']):
            raise AssertionError(hex(a))
        masked = {x['offset'] + i for x in w['relocations'] for i in range(4)}
        i = next(i for i in range(len(body)) if i not in masked)
        flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
        if not (not byte_progress.compare(flipped, target, w['relocations'])['relocation_qualified']):
            raise AssertionError(hex(a))
    if not (len(doc['windows']) == doc['windows_total']):
        raise AssertionError()
    if objdir:
        fresh = candidates(t, objdir, doc['crate'], [w['start'] for w in doc['windows']])
        for w in doc['windows']:
            ok = any(hashlib.sha256(f[1]).hexdigest() == w['body_sha256'] and not operand_check(t, o, f, w['start'])[1]
                     for o, f in fresh.get(w['start'], ()))
            if not (ok):
                raise AssertionError('rebuild does not reproduce ' + hex(w['start']))
    return doc


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--packet', type=Path)
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    p.add_argument('--probe', metavar='OBJDIR', help='print, per start listed in plan.json, how many equal bodies OBJDIR holds')
    a = p.parse_args()
    HERE = a.packet.resolve() if a.packet else HERE
    if a.probe:
        t, plan = Target(), json.loads((HERE / 'plan.json').read_text())
        found = candidates(t, a.probe, plan['crate'], [int(x, 16) for x in plan['only']])
        for x in plan['only']:
            print('probe', x, t.fde[int(x, 16)] - int(x, 16), 'equal bodies:', len(found.get(int(x, 16), ())))
    if a.write:
        write(a.write)
    if a.register:
        register()
    if a.verify:
        d = verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
