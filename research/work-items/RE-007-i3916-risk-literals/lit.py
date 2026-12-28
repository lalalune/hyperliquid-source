'''RE-007 #3916: compare the relocation-free .rodata literal sections that risk consumers reference with #115.

For each consumer in consumers.json (the same compiled consumers as RE-007-i3916-risk-jump-tables) the object
built by that packet's recipe holds the function symbol. Every R_X86_64_PC32 field of the function against the
section symbol of a .rodata input section that is PROGBITS, flags exactly ALLOC (not SHF_MERGE), at least 8 bytes
and without relocations gives that section's #115 address: field VA + displacement read at the #115 consumer
minus the addend minus the symbol's offset in the section. The compiled section bytes must equal #115 there. A section is registered when no data window
covers any byte of it and every registered code window that references an address inside it is an untagged risk
window (ownership.graph data references).

  python3 lit.py OBJDIR            compare and check records.json, compiled.bin and the shard
  python3 lit.py OBJDIR --write    rewrite records.json, compiled.bin, the shard and the evidence pins
  python3 lit.py                   no objects: check compiled.bin against #115, records.json and the shard
The capture and the objects are read as data and never run.
'''
import argparse, bisect, collections, hashlib, io, json, struct, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = 'research/data-windows/fp-risk-literals.json'
sys.path.insert(0, str(ROOT / 'research/work-items/RE-007-i3916-risk-jump-tables'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-fde-component-ownership'))
sys.path.insert(0, str(ROOT / 'tools'))
import jt  # noqa: E402

CONSUMERS = json.loads((HERE / 'consumers.json').read_text(encoding="utf-8"))
MIN = 8


def sha(b):
    return hashlib.sha256(b).hexdigest()


def data_windows():
    reg = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    rows = [w for w in reg['data_windows'] if isinstance(w, dict)]
    for s in reg['shards']:
        if s != SHARD:
            rows += json.loads((ROOT / s).read_text(encoding="utf-8")).get('data_windows', [])
    return sorted((w['address'], w['address'] + w['size'], w['id']) for w in rows)


def readers():
    import byte_progress, ownership
    _, _, rows = ownership.graph(4)
    code = {}
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('target') == 'node115':
            code.setdefault(w['start'], (w['id'], 'dependency' if w.get('dependency') else w['component']))
    refs = []
    for start, _, _, data_refs, _ in rows:
        for a in data_refs:
            refs.append((a, start))
    refs.sort()
    return refs, code


def sections(node, objdir):
    found = {}
    for c in CONSUMERS:
        path, _ = jt.find_object(objdir, c)
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        syms = list(elf.get_section_by_name('.symtab').iter_symbols())
        fn = [s for s in syms if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] == c['size'] and c['symbol'] in s.name][0]
        ti, start = fn['st_shndx'], int(c['start'], 16)
        target = node.read(start, c['size'])
        relocated = {r['sh_info'] for r in elf.iter_sections() if r['sh_type'] == 'SHT_RELA'}
        for r in elf.iter_sections():
            if r['sh_type'] != 'SHT_RELA' or r['sh_info'] != ti:
                continue
            for x in r.iter_relocations():
                off = x['r_offset'] - fn['st_value']
                sym = syms[x['r_info_sym']]
                if not 0 <= off < c['size'] or x['r_info_type'] != 2:
                    continue
                shndx = sym['st_shndx']
                if sym['st_info']['type'] not in ('STT_SECTION', 'STT_OBJECT', 'STT_NOTYPE') or not isinstance(shndx, int) or not 0 < shndx < elf.num_sections():
                    continue
                sec = elf.get_section(sym['st_shndx'])
                if (not sec.name.startswith('.rodata') or sym['st_shndx'] in relocated or sec['sh_flags'] != 2
                        or sec['sh_type'] != 'SHT_PROGBITS' or sec['sh_size'] < MIN):
                    continue
                va = start + off + struct.unpack_from('<i', target, off)[0] - x['r_addend'] - sym['st_value']
                body = sec.data()
                row = found.setdefault(va, dict(address=hex(va), size=len(body), compiled_sha256=sha(body), body=body,
                                                section=sec.name, consumers=[], equal=node.read(va, len(body)) == body))
                if row['compiled_sha256'] != sha(body):
                    raise ValueError('%#x: two different compiled sections' % va)
                if c['start'] not in row['consumers']:
                    row['consumers'].append(c['start'])
    return [found[k] for k in sorted(found)]


def compare(objdir):
    node = jt.Node()
    rows = sections(node, objdir)
    dws = data_windows()
    los = [d[0] for d in dws]
    refs, code = readers()
    keys = [r[0] for r in refs]
    blob = b''
    for r in rows:
        a, b = int(r['address'], 16), int(r['address'], 16) + r['size']
        i = bisect.bisect_right(los, b - 1) - 1
        r['covered_by'] = dws[i][2] if i >= 0 and dws[i][1] > a else None
        fs = sorted({f for _, f in refs[bisect.bisect_left(keys, a):bisect.bisect_left(keys, b)]})
        r['readers'] = [dict(start=hex(f), window=code.get(f, (None, None))[0], component=code.get(f, (None, None))[1]) for f in fs]
        r['risk_only'] = bool(fs) and all(code.get(f, (None, None))[1] == 'risk' for f in fs)
        r['registered'] = r['equal'] and r['covered_by'] is None and r['risk_only']
        body = r.pop('body')
        if r['registered']:
            r['source_offset'] = len(blob)
            blob += body
    return rows, blob


def shard(rows):
    out = []
    for r in rows:
        if not r.get('registered'):
            continue
        a = int(r['address'], 16)
        out.append(dict(id='node115-risk-literal-%x' % a, target='node115', component='risk',
                        label='rustc literal section read by %s (%d B)' % (', '.join(r['consumers']), r['size']),
                        section='.rodata', address=a, size=r['size'], target_body_sha256=r['compiled_sha256'],
                        source=dict(path=REL + '/compiled.bin', encoding='binary', offset=r['source_offset'], length=r['size'],
                                    body_sha256=r['compiled_sha256']),
                        source_kind='rustc 1.95.0 relocation-free .rodata input section of the compiled consumer',
                        boundary_basis='Complete relocation-free, non-merge .rodata input section at a PC32 reference',
                        evidence=REL + '/records.json', relocations=None))
    return dict(schema_version=1, windows=[], data_windows=out)


def check_recorded():
    node = jt.Node()
    rows = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['sections']
    blob = (HERE / 'compiled.bin').read_bytes()
    n = size = 0
    for r in rows:
        if not r['registered']:
            continue
        a, at = int(r['address'], 16), r['source_offset']
        part = blob[at:at + r['size']]
        if not (sha(part) == r['compiled_sha256'] and node.read(a, r['size']) == part):
            raise SystemExit('%s differs' % r['address'])
        n += 1
        size += r['size']
    if (ROOT / SHARD).read_text(encoding="utf-8") != json.dumps(shard(rows), indent=1) + '\n':
        raise SystemExit('shard differs from records.json')
    print('registered sections', n, 'bytes', size, 'equal to #115')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('objdir', type=Path, nargs='?')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.objdir is None:
        return check_recorded()
    rows, blob = compare(args.objdir.resolve())
    records = json.dumps(dict(target_sha256=jt.SHA, issue=3916, minimum_bytes=MIN, sections=rows), indent=1) + '\n'
    doc = json.dumps(shard(rows), indent=1) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(records, encoding="utf-8")
        (HERE / 'compiled.bin').write_bytes(blob)
        (ROOT / SHARD).write_text(doc, encoding="utf-8")
        path = ROOT / 'research/data-windows.json'
        reg = json.loads(path.read_text(encoding="utf-8"))
        if SHARD not in reg['shards']:
            reg['shards'].append(SHARD)
        for name in ('records.json', 'compiled.bin'):
            reg['evidence_sha256'][REL + '/' + name] = sha((HERE / name).read_bytes())
        path.write_text(json.dumps(reg, indent=2) + '\n', encoding="utf-8")
    c = collections.Counter()
    for r in rows:
        c['sections'] += 1
        c['equal'] += r['equal']
        c['covered'] += r['covered_by'] is not None
        c['shared or unread'] += r['equal'] and r['covered_by'] is None and not r['risk_only']
        c['registered'] += r['registered']
        c['registered bytes'] += r['size'] if r['registered'] else 0
    print(' '.join('%s %d' % kv for kv in c.items()))
    for r in rows:
        if r['equal'] and r['covered_by'] is None and not r['risk_only']:
            print('not risk-only', r['address'], r['size'], sorted({x['component'] for x in r['readers']}, key=str))
    if (HERE / 'records.json').read_text(encoding="utf-8") != records or (HERE / 'compiled.bin').read_bytes() != blob:
        raise SystemExit('records.json or compiled.bin differs from the recomputation')
    if (ROOT / SHARD).read_text(encoding="utf-8") != doc:
        raise SystemExit('shard differs from the recomputation')


if __name__ == '__main__':
    main()
