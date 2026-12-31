"""RE-001 #3914. Compare the direct key, deadline and both writer calls in one ELF."""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-agent-key-3be81e5'))
import check as key
from check import digest, m, parent, require, trees
from insertions import insertions

# Half-open instruction ranges, separated by two cursor initializations
# and the displaced landing pads. None is a complete FDE.
RUNS = [(0, 0x4ba), (0x517, 0x543), (0x5a0, 0x5e4), (0x650, m.SIZE)]


def spans(target, body, doc):
    fields = doc['references']
    x, y = m.START, doc['source_fde']['start']
    shifted = [(r['target_offset'], r['source_offset']) for r in fields
               if r['source_offset'] != r['target_offset']]
    require(shifted == [(p, p-3) for p in (0x5f2, 0x5fa, 0x607, 0x60f, 0x61c, 0x624)], 'pad shifts')
    a, b = key.decode(target), key.decode(body)
    for code, linked in ((a, False), (b, True)):
        require(key.key(code, False) == [0x250, 0x2a2, 0x32f], 'key path')
        key.drains(code, linked)
    key.sequence(a, 0x5e4, 'mov rbx, rax')
    key.edge(a, 0x5e7, 'jmp', 0x666)
    key.edge(b, 0x5e4, 'jmp', 0x62c)
    key.sequence(b, 0x62c, 'mov rbx, rax')
    key.edge(b, 0x62f, 'jmp', 0x666)
    output = []
    for lo, hi in RUNS:
        require(all(p in a and p in b or p == m.SIZE for p in (lo, hi)), 'instruction boundary')
        refs = [r for r in fields if lo <= r['target_offset'] < hi]
        mask = set()
        for r in refs:
            off = r['target_offset']
            require(off == r['source_offset'] and off+4 <= hi, 'shift in run')
            mask.update(range(off, off+4))
        require(len(mask) == 4*len(refs), 'overlapping fields')

        def matches(buf):
            return (len(buf) == m.SIZE and
                    all(buf[j] == target[j] for j in range(lo, hi) if j not in mask) and
                    all(m.dest(buf, y, r['source_offset']) == r['source_va'] for r in refs))

        require(matches(body), 'instruction mismatch')
        changed = bytearray(body)
        for j in range(lo, hi):
            changed[j] ^= 1
            require(not matches(changed), 'undetected mutation')
            changed[j] ^= 1
        output.append(dict(target=x+lo, linked=y+lo, size=hi-lo, fields=len(refs),
                           raw=sum(target[j] == body[j] for j in range(lo, hi)),
                           outside=hi-lo-len(mask), rejected=hi-lo))
    require(sum(r['fields'] for r in output) == 25, 'aligned reference count')
    return output


def control(node, path):
    img = m.Image(path)
    fn, = [s for s in img.elf.get_section_by_name('.symtab').iter_symbols() if '8maintain17' in s.name]
    require(fn['st_size'] == m.SIZE, 'control size')
    y = fn['st_value']
    buf = img.read(y, m.SIZE)
    target = node.read(m.START, m.SIZE)
    return dict(text=digest(img.elf.get_section_by_name('.text').data()), va=y,
                raw=sum(a == b for a, b in zip(target, buf)), compiled_hex=buf.hex(),
                hash_field=m.references(buf, y)[6][0], frame=m.frame(img, y))


def verify(node, root):
    path = root/'release/pending_prune'
    img = m.Image(path)
    syms = img.elf.get_section_by_name('.symtab')
    rs = {r['r_offset']: r for r in img.elf.get_section_by_name('.rela.text').iter_relocations()}
    bindings, info = parent(node, img, syms, rs, control=True)
    doc, body = m.analyse(node, path)
    require(doc['text_sha256'] == trees.DEFER and info['compiled_hex'] == body.hex(), 'defer build')
    require(all(bindings[r['target_va']] == r['source_va'] for r in doc['references']), 'binding drift')
    target = node.read(m.START, m.SIZE)
    doc['runs'] = spans(target, body, doc)
    doc.update(target_sha256=trees.SHA, target_routes=info['target_routes'], source_routes=info['source_routes'])
    doc['controls'] = [control(node, root/name) for name in ('schedule', 'let')]
    old, local = doc['controls']
    require(old['text'] == trees.SCHEDULE and old['raw'] == 868, 'schedule control')
    require(local['raw'] == 713 < doc['raw_equal_bytes'] and local['hash_field'] == 0x23d, 'local control')
    key.sequence(key.decode(bytes.fromhex(local['compiled_hex'])), 0x211, 'lea rdx, [rax + rcx*8 + 0x1c]')
    joint, raw = insertions(node, root, doc)
    writer, = [h for h in doc['helpers'] if h['start'] == 0x45927a0]
    require(writer['comparison']['raw_equal_bytes'] == 471, 'writer mismatch')
    doc['writer_calls'] = []
    for start, off in ((0x4717440, 117), (0x4716520, 161)):
        row, = [r for r in doc['helpers'] + joint['rows'] if r.get('start', r.get('target')) == start]
        y, dest = row['linked'], writer['linked']
        r = rs[y+off]
        s = syms.get_symbol(r['r_info_sym'])
        kind, add = r['r_info_type'], r['r_addend']
        for image, base, addr in ((img, y, dest), (node, start, 0x45927a0)):
            data = image.read(base, off+4)
            require(data[off-1] == 0xe8 and m.dest(data, base, off) == addr, 'writer edge')
        f = m.local_writer(img, syms, s, kind, add, dest)
        for args in [(2, add, dest), (kind, add+1, dest), (kind, add, dest+1), (kind, add+1, dest+1)]:
            try:
                m.local_writer(img, syms, s, *args)
            except ValueError:
                continue
            raise ValueError('writer control')
        doc['writer_calls'].append(dict(target=start, linked=y, offset=off, section=s['st_value'],
                                        addend=add, kind=kind, writer=dest, symbol=f.name, rejected=4))
    doc['insertions'] = joint
    return doc, body, raw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('directory', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    node = m.Image(m.ROOT/'artifacts/node/115/hl-node')
    require(digest(node.data) == trees.SHA, 'node')
    call = node.read(0x2be4149, 6)
    require(call[:2] == bytes.fromhex('ff15') and m.dest(call, 0x2be4149, 2) == 0x64e7908
            and node.relative[0x64e7908] == m.START, 'caller')
    first, second = [verify(node, args.directory/d) for d in ('first', 'second')]
    require(first == second, 'build drift')
    doc, body, raw = first
    print('node #115', trees.SHA, 'two links', doc['text_sha256'], flush=True)
    for name, r in zip(('schedule', 'local'), doc['controls']):
        print(name, r['text'], r['raw'], 'raw, hash field', hex(r['hash_field']), flush=True)
    print(hex(m.START), hex(doc['source_fde']['start']), doc['raw_equal_bytes'], '/', m.SIZE,
          'raw, unmatched,', len(doc['references']), 'references,', len(doc['source_routes']), 'routes', flush=True)
    for r in doc['runs']:
        print(hex(r['target']), hex(r['linked']), r['raw'], '/', r['size'], 'raw,', r['outside'],
              'outside', r['fields'], 'fields,', r['rejected'], 'controls', flush=True)
    for r in doc['writer_calls']:
        print(hex(r['target']), hex(r['linked']), '+', r['offset'], 'PLT32', hex(r['section']),
              '+', r['addend'], '+ 4 ->', hex(r['writer']), r['rejected'], 'controls', flush=True)
    for r in doc['iterator_mismatches']:
        print(hex(r['start']), r['raw_equal_bytes'], '/ 938 raw, unmatched', flush=True)
    print('39 disjoint helpers and loops', doc['insertions']['union'], flush=True)
    for name, data in [('body.bin', body), ('trees.bin', raw),
                       ('records.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)


if __name__ == '__main__':
    main()
