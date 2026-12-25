#!/usr/bin/env python3
"""Data objects that `fees` code of node #115 reads and that our own compiled objects contain.

  objects115.py --capture TAG OUT DIR   used by builds.py: compare the objects of one build, write OUT/caps/TAG.pickle
  objects115.py --select OUT            write records.json and data.bin from the captures
  objects115.py --register              write the shard and its index entries (run under the checkout lock)
  objects115.py --check                 recheck every committed number against the node; no build

An object gets its extent and bytes from a compiled input section (one entry of a merged section). Its address comes
from the relocation of a compiled function that equals a node function outside its relocation fields. The rules are
compare.py of RE-002-node115-data-objects. The node is read as data and never run.
"""
import bisect
import collections
import hashlib
import json
from pathlib import Path
import pickle
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').exists())
sys.path[:0] = [str(ROOT / 'research/work-items/RE-002-node115-data-objects'), str(ROOT / 'tools')]
import capstone                      # noqa: E402
from capstone import x86             # noqa: E402
import scan                          # noqa: E402

PACKET = 'research/work-items/RE-004-i3913-fees-data-objects'
SHARD, INDEX = 'research/data-windows/fees-data-objects.json', 'research/data-windows.json'
PREFIX = 'node115-fees-dataobj-'
FILE_BACKED = ('.rodata', '.data.rel.ro', '.data')
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor/'
TEXT_OWNERS = {b'`NaiveDate - TimeDelta` overflowed': 'vendored-crates', b'`NaiveDate + TimeDelta` overflowed': 'vendored-crates',
               b'called `Result::unwrap()` on an `Err` value': 'rust-core',
               b'assertion failed: index <= self.range.len()': 'vendored-crates'}



def sha(data):
    return hashlib.sha256(data).hexdigest()


def num(value):
    return int(value, 16) if isinstance(value, str) else value


class Image:
    """The node, its FDE extents, dynamic relocations and decoded RIP-relative operands."""

    def __init__(self):
        self.node = scan.Node()
        self.rel = self.node.relocations()
        self.slots = sorted(self.rel)
        self.extents = sorted(self.node.functions())
        self.starts = [a for a, _ in self.extents]
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def fde(self, address):
        i = bisect.bisect_right(self.starts, address) - 1
        return self.extents[i] if i >= 0 and address < self.extents[i][1] else None

    def operands(self, start, end):
        """(instruction, address of the 32-bit field, referenced address) of every RIP-relative operand."""
        for i in self.md.disasm(self.node.read(start, end - start), start):
            for op in i.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    yield i.address, i.address + i.disp_offset, i.address + i.size + op.mem.disp


def windows(folder, key):
    index = json.loads((ROOT / (folder + '.json')).read_text())
    for part in [index, *(json.loads((ROOT / path).read_text()) for path in index['shards'])]:
        for w in part.get(key, []):
            if w.get('target') == 'node115':
                yield w


def code_windows():
    return {num(w['start']): (num(w['end']), w.get('component'), w.get('dependency') or '', w['id'])
            for w in windows('research/byte-windows', 'windows')}


def data_windows(own):
    rows = []
    for w in windows('research/data-windows', 'data_windows'):
        if own or not w['id'].startswith(PREFIX):
            start = num(w['address'] if 'address' in w else w['start'])
            rows.append((start, start + (w.get('size') or w.get('bytes') or w['source']['length'])))
    return sorted(rows)


class Cover:
    def __init__(self, rows):
        self.rows, self.keys, self.reach = rows, [r[0] for r in rows], []
        top = 0
        for _, end in rows:
            top = max(top, end)
            self.reach.append(top)

    def touches(self, start, end):
        i = bisect.bisect_left(self.keys, end) - 1
        return i >= 0 and self.reach[i] > start


def destinations(image, code):
    """Data addresses that registered fees code names, directly or through a GOT slot, with the reading functions."""
    out = collections.defaultdict(dict)
    for start, (end, component, dependency, _) in code.items():
        if component != 'fees' or dependency:
            continue
        for at, _, target in image.operands(start, end):
            section = image.node.section(target)
            if section == '.got' and target in image.rel and not image.rel[target][1]:
                target = image.rel[target][2]
                section = image.node.section(target)
            if section in FILE_BACKED:
                out[target].setdefault(start, at)
    return out


def readers(image, code, targets):
    """Registered functions with a 32-bit field that leads to one of the addresses (a superset; operands decide later)."""
    import numpy as np
    text, wanted, out = image.node.by['.text'], np.array(sorted(targets)), set()
    for shift in range(4):
        field = np.frombuffer(image.node.data, '<i4', (text['size'] - 4 - shift) // 4, text['offset'] + shift).astype(np.int64)
        place = text['address'] + shift + 4 * np.arange(len(field), dtype=np.int64)
        for extra in (0, 1, 2, 4):           # bytes of an immediate after the field
            for k in np.nonzero(np.isin(place + 4 + field + extra, wanted))[0]:
                found = image.fde(int(place[k]))
                if found and found[0] in code:
                    out.add(found[0])
    return out


# ---- comparison with compiled objects -------------------------------------------------------------------------------

def capture(tag, out, folders):
    scan.load = lambda: {'refs': []}         # operands are decoded below, per paired function
    import compare
    import objects
    image, code = Image(), code_windows()
    text, cover = image.node.by['.text'], Cover(data_windows(False))
    wanted = destinations(image, code)
    pairable = {f for rows in wanted.values() for f in rows} | readers(
        image, code, [t for t in wanted if not cover.touches(t, t + 1)])

    class Target(compare.Target):
        def __init__(self):
            self.node, self.rel, self.slots, self.index, self.fields = image.node, image.rel, image.slots, {}, {}
            self.by_size, self.start = collections.defaultdict(list), {}
            for a, e in image.extents:
                if text['address'] <= a < text['address'] + text['size']:
                    self.start[a] = image.node.read(a, e - a)
                    if a in pairable:
                        self.by_size[e - a].append((a, self.start[a]))

        def operand(self, place):
            start, end = image.fde(place)
            if start not in self.fields:
                self.fields[start] = {field: target for _, field, target in image.operands(start, end)}
            return self.fields[start].get(place)

    class Comparer(compare.Comparer):
        """Also keeps the compiled bytes of each object, placed as a linker does, and the functions that lead to it."""
        content, via = {}, collections.defaultdict(set)

        def data(self, obj, sec, offset, va, ctx):
            verdict = super().data(obj, sec, offset, va, ctx)
            name, typ, flags, _, size, ent, _ = obj.secs[sec]
            if typ == 8 or not 0 <= offset <= size:
                return verdict
            body, lo, hi = obj.body(sec), 0, size
            if flags & objects.MERGE and flags & objects.STRINGS:
                lo, hi = offset, body.index(b'\0', offset) + 1
            elif flags & objects.MERGE:
                lo = offset - offset % ent
                hi = lo + ent
            base = va - offset
            key = (base + lo, hi - lo)
            if hi <= lo:
                return verdict
            if ctx:
                for _, s in ctx[0].funcs:
                    if s[3] == ctx[1]:
                        self.via[key].add((s[0], ctx[2] + s[4]))
            old = self.content.get(key)
            if old and compare.RANK[old['verdict']] >= compare.RANK[verdict]:
                return verdict
            data, slots, cells = bytearray(body[lo:hi]), [], 0
            for off, kind, sym, add in obj.rela(sec):
                if not lo <= off < hi:
                    continue
                home, s = self.resolve(obj, sym)
                if kind == 1:
                    data[off - lo:off - lo + 8] = bytes(8)
                    to = s[0] or (home.secs[s[3]][0] if home else '')
                    slots.append((off - lo, to))
                elif kind == 2 and ctx and home is ctx[0] and s[3] == ctx[1]:
                    struct.pack_into('<i', data, off - lo, ctx[2] + s[4] + add - (base + off))
                    cells += 1
                else:
                    return verdict           # a field with no rule: never registered
            self.content[key] = dict(verdict=verdict, section=name, data=bytes(data), slots=slots, cells=cells)
            return verdict

    comparer = Comparer(Target(), tag)
    for obj in objects.load([Path(f) for f in folders]):
        comparer.add(obj)
    comparer.run()
    names = []
    if tag == 'probe':
        for obj in comparer.objs:
            for sec, s in enumerate(obj.secs):
                rows = obj.rela(sec)
                if s[0].startswith('.data.rel.ro') and s[4] == 24 and len(rows) == 1 and rows[0][:2] == (0, 1):
                    home, sym = obj.syms[rows[0][2]], rows[0]
                    size, line, column = struct.unpack_from('<QII', obj.body(sec), 8)
                    at = home[4] + sym[3]
                    names.append(dict(path=obj.body(home[3])[at:at + size].decode(), line=line, column=column,
                                      section=s[0], data=obj.body(sec)))
    path = Path(out) / 'caps' / f'{tag}.pickle'
    path.write_bytes(pickle.dumps(dict(tag=tag, content=comparer.content, via=dict(comparer.via), locations=names,
                                       functions={a: v[4] for a, v in comparer.functions.items()})))
    print(f'  {tag}: {len(comparer.objs)} objects, {len(comparer.functions)} registered functions paired, '
          f'{sum(c["verdict"] == "equal" for c in comparer.content.values())} equal data objects')


# ---- selection ------------------------------------------------------------------------------------------------------

def owner(image, code, address, data, section, slots, path):
    """(component, dependency, basis) of one object."""
    if path:
        if path.startswith(VENDOR):
            return 'fees', 'vendored-crates', 'the file its name states'
        return 'fees', '', 'the file its name states (issue scope l1/fees/*, l1/raw_vlm.rs, l1/scaled_vlm.rs)'
    if data in TEXT_OWNERS:
        return 'fees', TEXT_OWNERS[data], 'library text'
    functions = [code.get(image.rel[address + o][2]) for o, _ in slots
                 if image.node.section(image.rel[address + o][2]) == '.text']
    if functions and section == '.data':
        if functions[0] is None:
            raise SystemExit(f'{address:#x}: initializer has no window')
        return functions[0][1], functions[0][2], 'the registered initializer ' + functions[0][3]
    if functions and all(functions) and len({f[2] for f in functions}) == 1 and functions[0][2]:
        return 'fees', functions[0][2], 'the registered library functions in its slots'
    return 'fees', '', 'the fees function that reads it'


def select(out):
    image, code = Image(), code_windows()
    wanted, cover = destinations(image, code), Cover(data_windows(False))
    missing = {t for t in wanted if not cover.touches(t, t + 1)}
    caps = [pickle.loads(p.read_bytes()) for p in sorted((Path(out) / 'caps').glob('*.pickle'))]
    places = [l for c in caps for l in c['locations']]
    records, blob, queue, done, left = [], bytearray(), sorted(missing), set(), []
    while queue:
        target = queue.pop(0)
        if any(num(r['address']) <= target < num(r['address']) + r['size'] for r in records) or target in done:
            continue
        done.add(target)
        best = None
        for c in caps:
            for (va, size), row in c['content'].items():
                if not va <= target < va + size:
                    continue
                same = row['data'] == image.node.read(va, size) and row['verdict'] in ('equal', 'callee')
                path, build, section = '', c['tag'], row['section']
                slots, data = row['slots'], row['data']
                if size == 24 and len(slots) == 1 and slots[0][0] == 0 and va in image.rel:
                    n, line, column = struct.unpack('<QII', image.node.read(va + 8, 16))
                    path = image.node.read(image.rel[va][2], n).decode()
                    if not same:
                        for l in places:
                            if (l['path'], l['line'], l['column']) == (path, line, column):
                                same, data, build, section = True, l['data'], 'probe', l['section']
                if not same or cover.touches(va, va + size):
                    continue
                via = sorted(v for v in c['via'].get((va, size), ()) if v[1] in code)
                rank = (row['verdict'] != 'equal', not via, c['tag'])
                if best is None or rank < best[0]:
                    best = (rank, va, size, data, section, slots, row['cells'], path, build, c['tag'], via)
        if best is None:
            left.append(target)
            continue
        _, va, size, data, section, slots, cells, path, build, placed_by, via = best
        component, dependency, basis = owner(image, code, va, data, image.node.section(va), slots, path)
        reader = min((f, at) for t, rows in wanted.items() if va <= t < va + size for f, at in rows.items()) \
            if any(va <= t < va + size for t in wanted) else None
        row = dict(address=hex(va), size=size, section=image.node.section(va), compiled_section=section, build=build,
                   placed_by=dict(build=placed_by, symbol=via[0][0], function=hex(via[0][1])) if via else None,
                   read_at=dict(function=hex(reader[0]), instruction=hex(reader[1])) if reader else None,
                   verdict='equal; name, line and column from the probe' if build == 'probe' else
                   'equal; a slot names a function whose body differs in our build' if best[0][0] else 'equal',
                   component=component, dependency=dependency, owner_basis=basis, offset=len(blob), sha256=sha(data),
                   cells=cells, relocations=[dict(offset=o, kind=8, width=8, addend=image.rel[va + o][2], compiled_target=s)
                                             for o, s in slots])
        if path:
            row['location'] = '%s:%d:%d' % (path, *struct.unpack_from('<II', data, 16))
        blob += data
        records.append(row)
        for o, _ in slots:                    # data that a kept object points to, except file names of Locations
            to = image.rel[va + o][2]
            if not path and image.node.section(to) in FILE_BACKED and not cover.touches(to, to + 1):
                queue.append(to)
    records.sort(key=lambda r: num(r['address']))
    order = bytearray()
    for r in records:
        order += blob[r['offset']:r['offset'] + r['size']]
        r['offset'] = len(order) - r['size']
    (HERE / 'data.bin').write_bytes(bytes(order))
    result = dict(target_sha256=scan.SHA256, destinations=len(wanted), without_window_before=len(missing),
                  open=[hex(t) for t in sorted(left)], records=records)
    (HERE / 'records.json').write_text(json.dumps(result, indent=1) + '\n')
    print(len(wanted), 'destinations,', len(missing), 'without a window;', len(records), 'objects,', len(order), 'bytes; open:',
          ' '.join(map(hex, sorted(left))) or 'none')


# ---- registry -------------------------------------------------------------------------------------------------------

def label(r, data):
    if 'location' in r:
        return 'panic Location ' + r['location']
    if r['cells']:
        return f'jump table of {r["cells"]} cells of {r["placed_by"]["function"]}'
    if r['section'] == '.data':
        return f'LazyLock static, initializer {r["relocations"][0]["addend"]:#x}, Once state 3 (incomplete)'
    if r['relocations']:
        slots = {x['offset']: x['addend'] for x in r['relocations']}
        if r['size'] == 16 and list(slots) == [0]:
            return 'string slice'
        if min(slots) >= 24 and struct.unpack_from('<Q', data, 16)[0] in (1, 2, 4, 8):
            return 'vtable (size %d, align %d) with methods ' % struct.unpack_from('<QQ', data, 8) + ' '.join(map(hex, slots.values()))
        return f'constant with {len(slots)} pointers'
    text = data.rstrip(b'\0')
    return 'literal ' + json.dumps(text.decode()) if text and all(32 <= c < 127 for c in text) else 'constant read by fees'


def rows():
    doc, blob, out = json.loads((HERE / 'records.json').read_text()), (HERE / 'data.bin').read_bytes(), []
    for i, r in enumerate(doc['records']):
        data = blob[r['offset']:r['offset'] + r['size']]
        row = dict(id=f'{PREFIX}{num(r["address"]):x}', target='node115', component=r['component'])
        if r['dependency']:
            row['dependency'] = r['dependency']
        row.update(label=label(r, data), section=r['section'], address=num(r['address']), size=r['size'],
                   target_body_sha256=r['sha256'],
                   source=dict(path=PACKET + '/data.bin', encoding='binary', offset=r['offset'], length=r['size'], body_sha256=sha(data)),
                   source_kind='rustc 1.95.0 object; pointer slots zero as in the file, addends from #115 .rela.dyn'
                   + ('; cells placed at the matched function' if r['cells'] else ''),
                   boundary_basis='Complete compiled input section or merge entry, placed by a relocation of a matched fees function',
                   evidence=PACKET + '/records.json',
                   relocations=dict(path=PACKET + '/records.json', pointer=['records', i, 'relocations']) if r['relocations'] else None)
        out.append(row)
    return out


def register():
    others = Cover(data_windows(False))
    taken = [r['address'] for r in rows() if others.touches(r['address'], r['address'] + r['size'])]
    if taken:
        raise SystemExit('another window covers ' + ' '.join(map(hex, taken)) + '; run --select again')
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=rows()), indent=1) + '\n')
    index = json.loads((ROOT / INDEX).read_text())
    for name in ('data.bin', 'records.json'):
        index['evidence_sha256'][f'{PACKET}/{name}'] = sha((HERE / name).read_bytes())
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    (ROOT / INDEX).write_text(json.dumps(index, indent=2) + '\n')
    print('registered', len(rows()), 'data windows')


def problems(image, r, data):
    """Why the node does not confirm one record; empty when it does."""
    from byte_progress import compare_data
    va, bad = num(r['address']), []
    dynamic = {va + i: (8, image.rel[va + i][2]) for i in range(r['size']) if va + i in image.rel}
    try:
        if not compare_data(data, image.node.read(va, r['size']), r['relocations'], dynamic, va)['raw_equal']:
            bad.append('bytes')
    except (ValueError, SystemExit) as error:
        bad.append(str(error))
    if image.node.section(va) != r['section']:
        bad.append('section')
    if r['read_at']:
        start, end = image.fde(num(r['read_at']['function']))
        found = [t for at, _, t in image.operands(start, end) if at == num(r['read_at']['instruction'])]
        found = [image.rel[t][2] if image.node.section(t) == '.got' and t in image.rel else t for t in found]
        if not any(va <= t < va + r['size'] for t in found):
            bad.append('reader')
    if r['cells']:
        start, end = image.fde(num(r['placed_by']['function']))
        starts = {i.address for i in image.md.disasm(image.node.read(start, end - start), start)}
        if len(data) != 4 * r['cells'] or any(va + c not in starts for c, in struct.iter_unpack('<i', data)):
            bad.append('cell')
    if 'location' in r:
        n, line, column = struct.unpack_from('<QII', data, 8)
        if va not in image.rel or n > 4096 or image.node.read(image.rel[va][2], n) + f':{line}:{column}'.encode() != r['location'].encode():
            bad.append('location')
    return bad


def check():
    image, doc, blob = Image(), json.loads((HERE / 'records.json').read_text()), (HERE / 'data.bin').read_bytes()
    code, own = code_windows(), {w['id']: w for w in windows('research/data-windows', 'data_windows') if w['id'].startswith(PREFIX)}
    rejected = tried = 0
    for r in doc['records']:
        data = blob[r['offset']:r['offset'] + r['size']]
        if sha(data) != r['sha256'] or problems(image, r, data):
            raise SystemExit(f'{r["address"]}: {problems(image, r, data)}')
        changed = [(dict(r), bytes([data[i] ^ 1 if i == k else data[i] for i in range(len(data))])) for k in range(len(data))]
        for shift in (-1, 1):
            changed.append((dict(r, address=hex(num(r['address']) + shift)), data))
        if r['relocations']:
            wrong = [dict(r['relocations'][0], addend=r['relocations'][0]['addend'] + 1), *r['relocations'][1:]]
            changed += [(dict(r, relocations=wrong), data), (dict(r, relocations=r['relocations'][1:]), data)]
        for row, body in changed:
            tried += 1
            rejected += bool(problems(image, row, body))
    kinds = collections.Counter((r['section'], r['dependency'] or r['component']) for r in doc['records'])
    print(f'{len(doc["records"])} objects, {len(blob)} bytes equal #115; {sum(len(r["relocations"]) for r in doc["records"])} pointer '
          f'slots, {sum(r["cells"] for r in doc["records"])} jump-table cells')
    for (section, who), n in sorted(kinds.items()):
        print(f'  {section} {who}: {n}')
    print(f'{rejected} of {tried} changed inputs refused (each byte flipped, address +-1, addend, missing slot)')
    if rejected != tried:
        raise SystemExit('a changed input was accepted')
    if list(own.values()) != rows():
        raise SystemExit('shard differs from records.json')
    wanted = destinations(image, code)
    before, now = Cover(data_windows(False)), Cover(data_windows(True))
    print(f'data destinations of registered fees code: {len(wanted)}; without a window: '
          f'{sum(not before.touches(t, t + 1) for t in wanted)} if this packet is left out, '
          f'{sum(not now.touches(t, t + 1) for t in wanted)} now')
    for t in sorted(wanted):
        if not now.touches(t, t + 1):
            print('  open', hex(t), image.node.section(t), 'read by', *map(hex, sorted(wanted[t])))


if __name__ == '__main__':
    if sys.argv[1:2] == ['--capture']:
        capture(sys.argv[2], sys.argv[3], sys.argv[4:])
    elif sys.argv[1:2] == ['--select']:
        select(sys.argv[2])
    elif sys.argv[1:] == ['--register']:
        register()
    elif sys.argv[1:] == ['--check']:
        check()
    else:
        raise SystemExit(__doc__)
