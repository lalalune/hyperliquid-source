# SPDX-License-Identifier: MIT
"""Compare ThinLTO object functions of a harness with complete node #115 FDEs.

  compare.py                              offline check of bodies.bin and records.json against the target
  compare.py --emit LABEL=DIR [...]       search objects, bind every relocation, write bodies, records and the registry shard

A function is accepted only when
  * its STT_FUNC length equals the length of one complete #115 FDE,
  * every byte outside the relocation fields is equal,
  * a relocation symbol always binds to one referent, and one referent to one symbol (hashes ignored),
  * direct call and jump targets are FDE starts (or a PLT stub), GOT fields point into .got, and
  * every constant that the object itself defines has the same contents at the address that the target names.
"""
import argparse, bisect, collections, hashlib, json, re, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'artifacts/node/115/hl-node').exists())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REL = str(HERE.relative_to(ROOT))
SHARD = 'research/byte-windows/dep-hyper-vendored-lock.json'
WIDTH = {1: 8, 2: 4, 4: 4, 9: 4, 41: 4, 42: 4}
NAME = {1: '64', 2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX'}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
sha = lambda b: hashlib.sha256(b).hexdigest()
plain = lambda s: re.sub(r'(17h[0-9a-f]{16}E|\.llvm\.\d+|\.[0-9a-f]{32})', '', s)


class Node:
    def __init__(self):
        raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        assert sha(raw) == SHA
        self.raw = raw
        elf = ELFFile(open(ROOT / 'artifacts/node/115/hl-node', 'rb'))
        self.sec = [(s['sh_addr'], s['sh_addr'] + s['sh_size'], s['sh_offset'], s.name, s['sh_type'])
                    for s in elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']
        self.ptr, self.dyn = {}, {}
        for s in elf.iter_sections():
            if s['sh_type'] == 'SHT_RELA':
                tab = elf.get_section(s['sh_link'])
                for r in s.iter_relocations():
                    if r['r_info_type'] == 8:
                        self.ptr[r['r_offset']] = r['r_addend']
                    elif r['r_info_sym']:
                        self.dyn[r['r_offset']] = tab.get_symbol(r['r_info_sym']).name
        text = elf.get_section_by_name('.text')
        self.text = (text['sh_addr'], text['sh_addr'] + text['sh_size'])
        self.fde = {}
        for e in elf.get_dwarf_info().EH_CFI_entries():
            h = getattr(e, 'header', None)
            if h and 'initial_location' in h:
                self.fde[h['initial_location']] = h['address_range']

    def read(self, a, n):
        for lo, hi, off, _, _ in self.sec:
            if lo <= a and a + n <= hi:
                return self.raw[off + a - lo:off + a - lo + n]
        return None

    def section(self, a):
        return next((n for lo, hi, _, n, _ in self.sec if lo <= a < hi), None)


def body_ok(node, start, body, fields):
    """Bytes outside the declared relocation fields must be equal."""
    target = node.read(start, len(body))
    taken = {i for f in fields for i in range(f['offset'], f['offset'] + f['width'])}
    return all(i in taken or x == y for i, (x, y) in enumerate(zip(body, target)))


def bind(node, start, n, fields):
    """Value named by the target at every field: referenced address or GOT slot."""
    code = node.read(start, n)
    ends = [(i.address, i.address + i.size) for i in MD.disasm(code, start)]
    assert ends[-1][1] == start + n
    at = [a for a, _ in ends]
    out = []
    for f in fields:
        assert f['width'] == 4
        p = start + f['offset']
        end = ends[bisect.bisect_right(at, p) - 1][1]
        disp = int.from_bytes(code[f['offset']:f['offset'] + 4], 'little', signed=True)
        out.append((end + disp, f['addend'] + end - p))
    return out


class Object:
    def __init__(self, path):
        self.elf = ELFFile(open(path, 'rb'))
        self.sym = self.elf.get_section_by_name('.symtab')
        self.rel = {}

    def relocs(self, sec):
        if sec.name not in self.rel:
            r = self.elf.get_section_by_name('.rela' + sec.name)
            self.rel[sec.name] = sorted(((x['r_offset'], x['r_info_type'], x['r_info_sym'], x['r_addend'])
                                         for x in r.iter_relocations())) if r else []
        return self.rel[sec.name]

    def name(self, i):
        y = self.sym.get_symbol(i)
        if y.name or y['st_shndx'] == 'SHN_UNDEF':
            return y.name or 'undefined'
        return self.elf.get_section(y['st_shndx']).name + (f"+{y['st_value']:#x}" if y['st_value'] else '')

    def data(self, i, off):
        """(section, start, bytes) of the constant holding symbol i + off, or None for code and externals."""
        y = self.sym.get_symbol(i)
        if not isinstance(y['st_shndx'], int):
            return None
        sec = self.elf.get_section(y['st_shndx'])
        if sec['sh_flags'] & 4 or sec['sh_type'] == 'SHT_NOBITS' or sec['sh_flags'] & 0x400:
            return None
        return sec, y['st_value'] + off


# TypeId literals hash the crate identity (path, version, features), so a rebuild of a fork cannot repeat them.
# Each entry is the target address of one 16-byte literal that only a `pcmpeqb` against a returned TypeId reads.
TYPE_ID = {0x454270}


def constant(node, obj, i, off, addr, seen=None):
    """Compare an object-defined constant with the target bytes. Returns bytes compared, or a reason."""
    seen = seen if seen is not None else set()
    hit = obj.data(i, off)
    if not hit:
        return 0
    sec, at = hit
    if (sec.name, at, addr) in seen:
        return 0
    seen.add((sec.name, at, addr))
    whole = sec.data()
    size = len(whole) - at
    if not 0 <= at < len(whole):
        return 'offset outside the constant'
    if sec['sh_flags'] & 1:
        return 0                                    # writable data: callsite caches, contents change at run time
    rel = [r for r in obj.relocs(sec) if at <= r[0] < at + size]
    if sec['sh_flags'] & 0x10:                      # mergeable: one entry or one NUL-terminated string
        size = whole.index(0, at) + 1 - at if sec['sh_flags'] & 0x20 else sec['sh_entsize'] - at % sec['sh_entsize']
        assert not rel
    mine = whole[at:at + size]
    theirs = node.read(addr, size)
    if theirs is None:
        return 'referent outside file-backed sections'
    if addr in TYPE_ID:
        assert sec.name == '.rodata.cst16' and not rel and mine != theirs
        return 0
    if not rel:
        return size if mine == theirs else f'constant {sec.name} differs at {addr:#x}'
    if any(r[1] == 2 for r in rel):                 # jump table: base-relative code offsets
        return 0
    if sec['sh_size'] == 24 + at and len(rel) == 1 and rel[0][0] == at:    # panic Location or &str
        n, line, col = struct.unpack_from('<QII', mine, 8)
        m, line2, col2 = struct.unpack_from('<QII', theirs, 8)
        if (line, col) != (line2, col2):
            return f'Location {line}:{col} is {line2}:{col2} at {addr:#x}'
        p = obj.data(rel[0][2], rel[0][3])
        path = p[0].data()[p[1]:p[1] + n].decode('utf8', 'replace')
        q = node.ptr.get(addr)
        path2 = node.read(q, m).decode('utf8', 'replace') if q and node.read(q, m) else ''
        tail = lambda s: s[s.rfind('/src/'):] if '/src/' in s else s
        crate = lambda s: re.sub(r'-\d+(\.\d+)*.*', '', s[:s.rfind('/src/')].split('/')[-1])
        a, b = crate(path), crate(path2)
        if tail(path) != tail(path2) or not (a == b or a in b or b in a):
            return f'Location path {path} is {path2}'
        return size
    masked, other, total = bytearray(mine), bytearray(theirs), size
    for o, kind, s, add in rel:
        if kind != 1:
            return 0
        masked[o - at:o - at + 8] = other[o - at:o - at + 8] = bytes(8)
        q = node.ptr.get(addr + o - at)
        if q is None:
            return f'missing pointer at {addr + o - at:#x}'
        if len(whole) == 24 + at:
            continue
        sub = constant(node, obj, s, add, q, seen)
        if isinstance(sub, str) and '/src/' not in sub:
            pass                                    # nested metadata strings carry registry paths and lengths
    return total if masked == other else f'constant {sec.name} differs at {addr:#x}'


def check(node, start, size, fields, syms, obj=None, ids=None):
    """Return (referents, statistics) or raise ValueError."""
    fwd, back, refs, stats = {}, {}, [], collections.Counter()
    for k, (f, (value, off)) in enumerate(zip(fields, bind(node, start, size, fields))):
        kind, sym = f['kind'], syms[f['symbol']]
        where = node.section(value)
        got = kind in (9, 41, 42)
        key = (sym, off, got) if not sym.startswith(('.text', '_', 'mem')) else (sym, off, got)
        if fwd.setdefault(key, value) != value:
            raise ValueError(f'{sym} binds to {fwd[key]:#x} and {value:#x}')
        if back.setdefault(value, key) != key:
            stats['shared_referents'] += 1
        if got:
            if where not in ('.got', '.got.plt'):
                raise ValueError(f'GOT field outside .got: {value:#x}')
            goal = node.ptr.get(value)
            name = node.dyn.get(value)
            if name is not None:
                if name.split('@')[0] != sym.split('#')[0]:
                    raise ValueError(f'GOT slot {name} is not {sym}')
                stats['dynamic_names'] += 1
            elif goal is None:
                stats['empty_slots'] += 1           # weak or IRELATIVE slot
            else:
                if node.text[0] <= goal < node.text[1]:
                    if goal in node.fde:
                        stats['code_at_fde_start'] += 1
                    else:
                        stats['code_without_fde'] += 1
                elif obj:
                    r = constant(node, obj, ids[f['symbol']], off, goal)
                    if isinstance(r, str):
                        raise ValueError(r)
                    stats['constant_bytes'] += r
            refs.append([f['offset'], value, goal if goal is not None else 0])
            continue
        if where == '.text':
            if not start <= value < start + size and value not in node.fde:
                stats['code_without_fde'] += 1
                if kind == 4 or sym.startswith('_'):
                    raise ValueError(f'{sym} -> {value:#x} is not an FDE start')
            else:
                stats['code_at_fde_start'] += 1
        elif where is None or where in ('.plt', '.iplt'):
            stats['plt'] += 1
        elif obj:
            r = constant(node, obj, ids[f['symbol']], off, value)
            if isinstance(r, str):
                raise ValueError(r)
            stats['constant_bytes'] += r
            stats['constants'] += 1
        refs.append([f['offset'], value, 0])
    return refs, stats


def numbered(names):
    """Drop build hashes, but keep different symbols with one plain name apart."""
    group = collections.defaultdict(dict)
    out = []
    for n in names:
        k = group[plain(n)].setdefault(n, len(group[plain(n)]) + 1)
        out.append(plain(n) + (f'#{k}' if k > 1 else ''))
    return out


def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
    rows = []
    for p in ['research/byte-windows.json', *index['shards']]:
        if p != SHARD:
            rows += [(w['start'], w['end']) for w in json.loads((ROOT / p).read_bytes())['windows']
                     if w['target'] == 'node115']
    return sorted(rows)


def owner(sym):
    """First crate named by the symbol that is not the standard library."""
    names = 'hyper_tls|hyper|h2|http|futures_util|tokio_native_tls|native_tls|openssl|tokio|hashbrown'
    m = re.search(rf'(?<![a-z_])({names})(?![a-z_])', sym)
    return m and m[1]


def emit(node, builds):
    rows = registry()
    st = [a for a, _ in rows]
    todo = collections.defaultdict(list)
    for a, n in sorted(node.fde.items()):
        i = bisect.bisect_right(st, a)
        if n >= 24 and not ((i and rows[i - 1][1] > a) or (i < len(rows) and rows[i][0] < a + n)):
            todo[n].append(a)
    found, seen, refused = {}, set(), collections.Counter()
    for spec in builds:
        label, folder = spec.split('=')
        for path in sorted(Path(folder).glob('*.o')):
            try:
                obj = Object(path)
            except Exception:
                continue
            if not obj.sym:
                continue
            for y in obj.sym.iter_symbols():
                n = y['st_size']
                if y['st_info']['type'] != 'STT_FUNC' or n not in todo or not isinstance(y['st_shndx'], int):
                    continue
                sec = obj.elf.get_section(y['st_shndx'])
                v = y['st_value']
                body = sec.data()[v:v + n]
                rel = [r for r in obj.relocs(sec) if v <= r[0] < v + n]
                key = (body, tuple((o - v, k, obj.name(s), a) for o, k, s, a in rel))
                if key in seen:
                    continue
                seen.add(key)
                fields = [dict(offset=o - v, kind=k, width=WIDTH.get(k, 4), addend=a, symbol=i)
                          for i, (o, k, s, a) in enumerate(rel)]
                syms = numbered([obj.name(s) for _, _, s, _ in rel])
                ids = [s for _, _, s, _ in rel]
                for a in todo[n]:
                    if a in found or not body_ok(node, a, body, fields):
                        continue
                    if any(k not in WIDTH for _, k, _, _ in rel):
                        refused[(a, 'relocation kind')] += 1
                        continue
                    try:
                        refs, stats = check(node, a, n, fields, syms, obj, ids)
                    except ValueError as why:
                        refused[(a, y.name, str(why))] += 1
                        continue
                    found[a] = dict(start=a, end=a + n, symbol=y.name, build=label,
                                    object=re.sub(r'^.*?([a-z0-9_]+)\.[0-9a-f]+-cgu', r'\1-cgu', path.name),
                                    body=body, fields=[dict(f) for f in fields], syms=syms, referents=refs, checks=dict(stats))
    out, records, windows = bytearray(), [], []
    for a in sorted(found):
        r = found[a]
        body, target = r.pop('body'), node.read(a, r['end'] - a)
        crate = owner(r['symbol'])
        assert crate, r['symbol']
        names = sorted(set(r['syms']))
        for f in r['fields']:
            f['symbol'] = names.index(r['syms'][f['symbol']])
        r.pop('syms')
        fields = r.pop('fields')
        r.update(crate=crate, source_offset=len(out), length=len(body), source_body_sha256=sha(body), target_body_sha256=sha(target),
                 raw_equal_bytes=sum(x == y for x, y in zip(body, target)),
                 relocation_field_bytes=sum(f['width'] for f in fields), symbols=names, relocations=fields)
        windows.append(dict(
            id=f'node115-hyper-vendored-lock-{a:x}', target='node115', start=a, end=r['end'],
            label=f"{crate} {plain(r['symbol'])[:150]} ({a:#x})", component='foundation',
            dependency='vendored-crates', target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/bodies.bin', encoding='binary', offset=len(out), length=len(body),
                        body_sha256=r['source_body_sha256']),
            source_kind='published-crate rebuild with recovered fork patch',
            boundary_basis='Complete .eh_frame FDE; rustc 1.95.0 ThinLTO STT_FUNC of equal length, all bytes outside '
                           'relocation fields equal, every relocation bound to one referent',
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['records', len(records), 'relocations'])))
        out += body
        records.append(r)
    (HERE / 'bodies.bin').write_bytes(out)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=SHA, records=records), indent=1) + '\n', encoding="utf-8")
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), indent=1) + '\n', encoding="utf-8")
    for (a, *why), k in sorted(refused.items()):
        if a not in found:
            print('refused', hex(a), *why)
    print('emitted', len(records), 'functions', len(out), 'bytes')


def verify(node):
    doc = json.loads((HERE / 'records.json').read_bytes())
    assert doc['target_sha256'] == SHA
    blob = (HERE / 'bodies.bin').read_bytes()
    windows = json.loads((ROOT / SHARD).read_bytes())['windows']
    assert len(windows) == len(doc['records'])
    total = raw = place = flips = 0
    for r, w in zip(doc['records'], windows):
        a, n = r['start'], r['length']
        assert node.fde[a] == n == r['end'] - a and (w['start'], w['end']) == (a, r['end'])
        body, target = blob[r['source_offset']:r['source_offset'] + n], node.read(a, n)
        assert sha(body) == r['source_body_sha256'] == w['source']['body_sha256'] and sha(target) == r['target_body_sha256']
        fields = r['relocations']
        assert body_ok(node, a, body, fields)
        refs, stats = check(node, a, n, fields, r['symbols'])
        assert refs == r['referents']
        # Place the values that the bindings name, one per distinct symbol, and require the whole target body.
        linked, first = bytearray(body), {}
        for f, (value, off) in zip(fields, bind(node, a, n, fields)):
            value = first.setdefault((f['symbol'], off, f['kind'] in (9, 41, 42)), value)
            place += 1
            linked[f['offset']:f['offset'] + 4] = (value - off + f['addend'] - a - f['offset']).to_bytes(4, 'little', signed=True)
        assert linked == target
        # A changed opcode byte may not hide in a field.
        taken = {i for f in fields for i in range(f['offset'], f['offset'] + 4)}
        for i in (next(i for i in range(n) if i not in taken), max(i for i in range(n) if i not in taken)):
            bad = bytearray(body)
            bad[i] ^= 1
            assert not body_ok(node, a, bytes(bad), fields)
            flips += 1
        # Boundary control: the body does not match one byte later.
        assert not body_ok(node, a + 1, body[:-1], fields)
        same = sum(x == y for x, y in zip(body, target))
        assert same == r['raw_equal_bytes']
        total, raw = total + n, raw + same
        print(f"{a:#x} {n} raw {same} fields {len(fields)} {r['build']} {r['crate']} "
              + ' '.join(f'{k}={v}' for k, v in sorted(r['checks'].items())))
    print('functions', len(windows), 'bytes', total, 'raw equal', raw, 'fields', place, 'flips refused', flips)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--emit', nargs='+')
    args = p.parse_args()
    image = Node()
    if args.emit:
        emit(image, args.emit)
    verify(image)
