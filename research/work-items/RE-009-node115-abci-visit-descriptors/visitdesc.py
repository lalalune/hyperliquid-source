'''Compare the remaining 40-byte &dyn Visit item descriptors of the abci state-root visitors of node #115 with the
vtables rustc 1.95.0 emits for a stand-in crate that has one type per (drop, size, align) layout.

A descriptor is a 40-byte .data.rel.ro object [drop_in_place or 0, size, align, visit, children] whose two method
slots are RELATIVE words to the starts of registered abci code windows and whose drop word is either a RELATIVE
word into .text or zero without any relocation.

  visitdesc.py --scan        find the descriptors, their code referrers and owners (candidates.json, crate/src/lib.rs)
  visitdesc.py --build DIR   compile crate/src/lib.rs with rustc 1.95.0 into DIR/model.o
  visitdesc.py --objects DIR take one 40-byte model vtable per layout out of DIR/model.o (model.bin, model.json)
  visitdesc.py --verify      check candidates.json and the model against #115 (default)
  visitdesc.py --register    write the data-window shard and pin the evidence
The capture is read as data and never run.
'''
import argparse, bisect, collections, hashlib, io, json, re, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/RE-009-node115-abci-visit-descriptors'
SHARD = 'research/data-windows/fp-abci-visit-descriptors.json'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NL = chr(10)
RUSTC = ['rustc', '+1.95.0', '--edition', '2021', '--crate-type', 'lib', '--crate-name', 'visitdesc', '--emit', 'obj',
         '--target', 'x86_64-unknown-linux-gnu', '-C', 'opt-level=3', '-C', 'codegen-units=1', '-C', 'panic=abort']


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if digest(self.data) != SHA:
            raise ValueError('target digest')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = [s for s in self.elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']
        self.rela = {}
        for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations():
            self.rela[r['r_offset']] = (r['r_info_type'], r['r_addend'])
        t = self.elf.get_section_by_name('.text')
        self.text = (t['sh_addr'], t['sh_addr'] + t['sh_size'])
        ro = self.elf.get_section_by_name('.data.rel.ro')
        self.relro = (ro['sh_addr'], ro['sh_addr'] + ro['sh_size'])

    def section(self, va):
        for s in self.sections:
            if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']:
                return s
        raise ValueError('unmapped ' + hex(va))

    def read(self, va, size):
        s = self.section(va)
        o = s['sh_offset'] + va - s['sh_addr']
        return self.data[o:o + size]

    def words(self, va):
        return {o - va: self.rela[o] for o in range(va, va + 40) if o in self.rela}


def registry():
    code, data = [], []
    for root in ('research/byte-windows.json', 'research/data-windows.json'):
        idx = json.loads((ROOT / root).read_text(encoding="utf-8"))
        for p in [root] + idx.get('shards', []):
            if p == SHARD:
                continue
            doc = idx if p == root else json.loads((ROOT / p).read_text(encoding="utf-8"))
            for k in ('windows', 'data_windows'):
                for w in doc.get(k) or []:
                    if w.get('target') != 'node115':
                        continue
                    s = int(str(w.get('start', w.get('address'))), 0)
                    e = int(str(w['end']), 0) if 'end' in w else s + w['size']
                    (code if k == 'windows' else data).append((s, e, w['id'], w.get('component'), w.get('dependency')))
    code.sort()
    data.sort()
    return code, data


def at(rows, starts, a):
    k = bisect.bisect_right(starts, a) - 1
    return rows[k] if k >= 0 and rows[k][0] <= a < rows[k][1] else None


def layout(drop, size, align):
    return '%s_%d_%d' % ('d' if drop else 'n', size, align)


def shape(node, va):
    '''Return (drop addend or None, size, align, visit, children) when va holds a descriptor, else None.'''
    w = node.words(va)
    if set(w) - {0, 0x18, 0x20} or 0x18 not in w or 0x20 not in w:
        return None
    if w[0x18][0] != 8 or w[0x20][0] != 8 or (0 in w and w[0][0] != 8):
        return None
    raw = node.read(va, 40)
    size, align = struct.unpack_from('<QQ', raw, 8)
    if not (align and align & (align - 1) == 0 and align <= 4096 and size < 1 << 24 and size % align == 0):
        return None
    drop = w[0][1] if 0 in w else None
    if drop is None and raw[:8] != bytes(8):
        return None
    if drop is not None and not (node.text[0] <= drop < node.text[1]):
        return None
    return drop, size, align, w[0x18][1], w[0x20][1]


def scan():
    node = Node()
    code, data = registry()
    cs, ds = [c[0] for c in code], [d[0] for d in data]
    cands = []
    for va in range(node.relro[0], node.relro[1] - 40, 8):
        s = shape(node, va)
        if not s:
            continue
        wv, wc = at(code, cs, s[3]), at(code, cs, s[4])
        if wv and wc and wv[0] == s[3] and wc[0] == s[4] and 'abci' in (wv[3], wc[3]):
            cands.append((va, s, wv, wc))
    want = {c[0] for c in cands}
    inner = {o: va for va in want for o in range(va + 8, va + 40, 8)}
    split = collections.defaultdict(set)
    for o, (t, a) in node.rela.items():
        if a in inner:
            split[inner[a]].add(hex(a))
    lo, hi = node.text
    body = node.read(lo, hi - lo)
    refs = collections.defaultdict(list)
    for m in re.finditer(rb'[\x48\x4c][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', body):
        i = m.start() + 3
        dest = lo + i + 4 + struct.unpack_from('<i', body, i)[0]
        if dest in inner:
            split[inner[dest]].add(hex(dest))
        if dest in want:
            w = at(code, cs, lo + m.start())
            refs[dest].append(dict(site=hex(lo + m.start()), window=w and w[2], component=w and w[3], dependency=w and w[4]))
    dref = collections.defaultdict(list)
    for o, (t, a) in node.rela.items():
        if a in want:
            dref[a].append(hex(o))
    out = []
    for va, (drop, size, align, v, c), wv, wc in cands:
        k = bisect.bisect_left(ds, va + 40) - 1
        cover = []
        while k >= 0 and data[k][0] < va + 40:
            if data[k][1] > va:
                cover.append(data[k][2])
            k -= 1
        owners = sorted({(r['component'], r['dependency']) for r in refs[va]}, key=str)
        state = 'covered' if cover else 'misframed' if split[va] else 'kept' if refs[va] and owners == [('abci', None)] else 'dropped'
        relocs = ([dict(offset=0, width=8, kind=8, addend=drop)] if drop is not None else []) + [
            dict(offset=0x18, width=8, kind=8, addend=v), dict(offset=0x20, width=8, kind=8, addend=c)]
        out.append(dict(address=hex(va), size=40, layout=layout(drop is not None, size, align), item_size=size,
                        item_align=align, visit=[hex(v), wv[2]], children=[hex(c), wc[2]], code_references=refs[va],
                        data_references=sorted(dref[va]), inner_references=sorted(split[va]), owners=owners, covered_by=cover, state=state,
                        target_body_sha256=digest(node.read(va, 40)), relocations=relocs))
    c = collections.Counter(r['state'] for r in out)
    print(len(out), 'descriptor objects with both method slots at abci window starts;', dict(sorted(c.items())))
    for r in out:
        if r['state'] in ('dropped', 'misframed'):
            print(r['state'], r['address'], r['layout'], 'owners', r['owners'], 'inner references', r['inner_references'])
            continue
        if False:
            print('dropped', r['address'], r['layout'], 'owners', r['owners'])
    kept = [r for r in out if r['state'] == 'kept']
    lay = sorted({(r['layout'][0] == 'd', r['item_size'], r['item_align']) for r in kept})
    print(len(kept), 'kept,', 40 * len(kept), 'B, in', len(lay), 'layouts')
    (HERE / 'candidates.json').write_text(json.dumps(json.loads(json.dumps(dict(target_sha256=SHA, records=out))), indent=1) + NL, encoding="utf-8")
    (HERE / 'crate/src').mkdir(parents=True, exist_ok=True)
    (HERE / 'crate/src/lib.rs').write_text(crate_source(lay), encoding="utf-8")


def crate_source(lays):
    H = chr(35)
    L = ['//! Stand-in item types for the &dyn Visit descriptors of RE-009-node115-abci-visit-descriptors.',
         '//! One type per (drop, size, align) layout; only the vtable words drop, size and align are compared.',
         'pub trait Visit {', '    fn visit(&self, out: &mut Vec<u8>);', '    fn children(&self, out: &mut Vec<u8>) -> usize;', '}']
    if any(d and not s for d, s, a in lays):
        L.append('pub static mut DROPPED: u8 = 0;')
    for drop, size, align in lays:
        n = 'T' + layout(drop, size, align)
        L.append(H + '[repr(C, align(%d))]' % align)
        L.append('pub struct %s(pub [u8; %d]);' % (n, size))
        L.append('impl Visit for %s {' % n)
        L.append('    ' + H + '[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(%d) }' % (size & 0xff))
        L.append('    ' + H + '[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(%d); %d }' % (align & 0xff, size))
        L.append('}')
        if drop and size:
            L.append('impl Drop for %s { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), %d) } } }' % (n, size & 0xff))
        elif drop:
            L.append('impl Drop for %s { fn drop(&mut self) { unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(DROPPED), %d) } } }' % (n, align & 0xff))
        L.append(H + '[no_mangle] pub fn dyn_%s(x: &%s) -> &dyn Visit { x }' % (layout(drop, size, align), n))
    return NL.join(L) + NL


def build(directory):
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    subprocess.run(['rustc', '+1.95.0', '--version'], check=True)
    subprocess.run(RUSTC + ['-o', str(d / 'model.o'), str(HERE / 'crate/src/lib.rs')], check=True)
    print('built model.o', digest((d / 'model.o').read_bytes()))


def objects(directory):
    '''For each dyn_<layout> function, follow its relocation to the 40-byte .data.rel.ro vtable section it names.'''
    blob = (Path(directory) / 'model.o').read_bytes()
    elf = ELFFile(io.BytesIO(blob))
    secs = list(elf.iter_sections())
    syms = list(elf.get_section_by_name('.symtab').iter_symbols())
    relsec = {s['sh_info']: s for s in secs if s['sh_type'] == 'SHT_RELA'}
    out, model = {}, bytearray()
    for i, s in enumerate(secs):
        if not s.name.startswith('.text.dyn_'):
            continue
        lay = s.name[len('.text.dyn_'):]
        named = set()
        for r in relsec[i].iter_relocations():
            sym = syms[r['r_info_sym']]
            if isinstance(sym['st_shndx'], int) and secs[sym['st_shndx']].name.startswith('.data.rel.ro'):
                named.add((sym['st_shndx'], sym['st_value'] + r['r_addend'] + 4))
        if len(named) != 1:
            raise ValueError('vtable reference of ' + lay + ': ' + str(named))
        (sh, off), = named
        vs = secs[sh]
        if vs['sh_size'] != 40 or off != 0:
            raise ValueError('vtable section of ' + lay)
        body = vs.data()
        rel = sorted((dict(offset=r['r_offset'], kind=r['r_info_type'], symbol=syms[r['r_info_sym']].name, addend=r['r_addend'])
                      for r in relsec[sh].iter_relocations()), key=lambda x: x['offset'])
        out[lay] = dict(section=vs.name, source_offset=len(model), source_body_sha256=digest(body), model_relocations=rel)
        model += body
    (HERE / 'model.bin').write_bytes(bytes(model))
    doc = dict(rustc=' '.join(RUSTC), crate_sha256=digest((HERE / 'crate/src/lib.rs').read_bytes()),
               model_sha256=digest(bytes(model)), layouts=dict(sorted(out.items())))
    (HERE / 'model.json').write_text(json.dumps(doc, indent=1) + NL, encoding="utf-8")
    print(len(out), 'model vtables,', len(model), 'B')


def verify():
    node = Node()
    m = json.loads((HERE / 'model.json').read_text(encoding="utf-8"))
    model = (HERE / 'model.bin').read_bytes()
    if digest(model) != m['model_sha256'] or digest((HERE / 'crate/src/lib.rs').read_bytes()) != m['crate_sha256']:
        raise ValueError('model digest')
    doc = json.loads((HERE / 'candidates.json').read_text(encoding="utf-8"))
    if doc['target_sha256'] != SHA:
        raise ValueError('candidates target')
    kept, unequal = [], []
    for r in doc['records']:
        va = int(r['address'], 16)
        target = node.read(va, 40)
        if digest(target) != r['target_body_sha256'] or node.section(va).name != '.data.rel.ro':
            raise ValueError('target ' + r['address'])
        s = shape(node, va)
        if not s or layout(s[0] is not None, s[1], s[2]) != r['layout']:
            raise ValueError('shape ' + r['address'])
        if r['relocations'] != [dict(offset=k, width=8, kind=t, addend=a) for k, (t, a) in sorted(node.words(va).items())]:
            raise ValueError('relocation records ' + r['address'])
        if r['state'] != 'kept':
            continue
        if not (r['code_references'] and r['owners'] == [['abci', None]] and not r['covered_by'] and not r['inner_references']):
            raise ValueError('kept rule ' + r['address'])
        lm = m['layouts'][r['layout']]
        body = model[lm['source_offset']:lm['source_offset'] + 40]
        if [x['offset'] for x in lm['model_relocations']] != [x['offset'] for x in r['relocations']] or any(
                x['kind'] != 1 for x in lm['model_relocations']):
            unequal.append((r['address'], 'relocation offsets'))
        elif body != target:
            unequal.append((r['address'], 'bytes'))
        else:
            kept.append(r)
    for u in unequal:
        print('UNEQUAL', *u)
    if unequal:
        raise ValueError('%d kept records differ from the model' % len(unequal))
    print(len(kept), 'kept descriptors raw-equal to the model vtable of their layout,', 40 * len(kept), 'B, in',
          len({r['layout'] for r in kept}), 'layouts; all', len(doc['records']), 'records match #115')
    return doc, kept, m


def register():
    doc, kept, m = verify()
    out = []
    for i, r in enumerate(doc['records']):
        if r['state'] != 'kept':
            continue
        va = int(r['address'], 16)
        lm = m['layouts'][r['layout']]
        drop = 'drop_in_place' if r['layout'][0] == 'd' else 'drop none'
        out.append(dict(
            id='node115-abci-visit-descriptor-%x' % va, target='node115', component='abci',
            label='&dyn Visit item descriptor of the abci state-root visitors (%s, size %d, align %d, visit %s, children %s) (%#x)'
                  % (drop, r['item_size'], r['item_align'], r['visit'][0], r['children'][0], va),
            section='.data.rel.ro', address=va, size=40, target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/model.bin', encoding='binary', offset=lm['source_offset'], length=40,
                        body_sha256=lm['source_body_sha256']),
            source_kind='rustc 1.95.0 vtable of the stand-in type T%s in crate/src/lib.rs (layout model: drop presence, size and align only); relocation addends from #115 .rela.dyn' % r['layout'],
            boundary_basis='one 40-byte .data.rel.ro input section in the model; the #115 object has RELATIVE words only at the model relocation offsets, both method slots at abci code window starts',
            evidence=REL + '/candidates.json',
            relocations=dict(path=REL + '/candidates.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=out), separators=(',', ':')) + NL, encoding="utf-8")
    path = ROOT / 'research/data-windows.json'
    reg = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    for name in ('model.bin', 'candidates.json'):
        reg['evidence_sha256'][REL + '/' + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + NL, encoding="utf-8")
    print('registered', len(out), 'data windows', 40 * len(out), 'B')


def main():
    p = argparse.ArgumentParser()
    g = p.add_mutually_exclusive_group()
    g.add_argument('--scan', action='store_true')
    g.add_argument('--build', metavar='DIR')
    g.add_argument('--objects', metavar='DIR')
    g.add_argument('--verify', action='store_true')
    g.add_argument('--register', action='store_true')
    a = p.parse_args()
    if a.scan:
        return scan()
    if a.build:
        return build(a.build)
    if a.objects:
        return objects(a.objects)
    if a.register:
        return register()
    verify()


if __name__ == '__main__':
    main()
