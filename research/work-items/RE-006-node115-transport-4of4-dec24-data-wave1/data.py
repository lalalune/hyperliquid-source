"""Data that transport and storage functions of node #115 name directly, compared with the data their rebuilds name.

A compiled function counts for a window when its code equals #115 outside its relocation fields. A field of it that
names .rodata or .data.rel.ro gives one item: the symbol, constant, string or section on the compiled side, and the
address that the same field has in #115. The item is equal when every byte is, with
  - jump table entries computed from the compiled arms at the window's address
  - pointers zero-filled as in the file, each .rela.dyn addend being the address of what the compiled slot names
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import copy
import json
import multiprocessing
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1'),
                str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24')]
import closure  # noqa: E402
import placer  # noqa: E402

require, sha, uc, ROOT = closure.require, closure.sha, closure.uc, closure.ROOT
DATA = ('.rodata', '.data.rel.ro')
STRINGS, RELATIVE = 0x20, 8


class Image:
    def __init__(self):
        self.target = uc.load_target()
        s = self.target.secs['.rela.dyn']
        rows = struct.iter_unpack('<QQq', self.target.data[s['offset']:s['offset'] + s['size']])
        self.pointer = {at: add for at, info, add in rows if info & 0xffffffff == RELATIVE}

    def section(self, va, size=1):
        for name in DATA:
            s = self.target.secs[name]
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                return name
        return None

    def read(self, va, size):
        s = self.target.secs[self.section(va, size)]
        at = s['offset'] + va - s['address']
        return self.target.data[at:at + size]


def piece(obj, sec, value, size, kind, add):
    """(start, end) of what a PC32 field names inside its section, and the offset of the field's S from start."""
    raw, name = obj.section(sec), obj.section_name(sec)
    pool, at = re.search(r'\.cst(\d+)$', name), value + (add + 4 if kind == placer.SECTION else 0)
    if obj.sh[sec][2] & STRINGS:
        return at, raw.index(b'\0', at) + 1
    if pool:
        width = int(pool[1])
        return at - at % width, at - at % width + width
    return (value, len(raw)) if kind == placer.SECTION else (value, value + size)


def slot_name(obj, index, add):
    """What a compiled pointer names, without path-dependent hashes."""
    name, kind, sec, _, _ = obj.syms[index]
    entry = [f[0] for f in obj.functions() if f[1:3] == (sec, add)] if kind == placer.SECTION else []
    text = sorted(entry[0])[0] if entry else obj.text(name) if name else obj.section_name(sec)
    return re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+|anon\.[0-9a-f]+\.\d+', '', text)


def slot_equal(image, build, obj, index, add, va):
    """Whether #115 holds at va what the compiled pointer names."""
    name, kind, sec, value, size = obj.syms[index]
    text = obj.text(name) if name else ''
    if sec == 0:
        found = build.find(text)
        if not found:
            return False
        obj, sec, value, size, kind = found
    if kind == placer.SECTION and obj.section_name(sec).startswith('.text'):
        entry = [f for f in obj.functions() if f[1:3] == (sec, add)]
        if not entry:
            return False
        value, size, kind, add = add, entry[0][3], placer.FUNC, 0
    if kind == placer.FUNC:
        fde = image.target.fdes.get(va - add)
        if not fde or fde['end'] != va - add + size:
            return False
        body, fields = obj.body(sec, value, size)
        code = image.target.body(va - add, size)
        return uc.same_code(body, fields, code) and obj.relaxed(sec, value, body, code)
    raw = obj.section(sec)[value + add:value + size if size else None]
    if obj.sh[sec][2] & STRINGS:
        raw = raw[:raw.index(b'\0') + 1]
    plain = not any(value <= at < value + max(size, 1) for at in obj.relocations(sec))
    return bool(raw) and plain and image.section(va, len(raw)) is not None and image.read(va, len(raw)) == raw


def items(image, build, starts):
    """address -> item for every equal piece of data that the compiled windows name."""
    sizes, found = {}, {}
    for start in starts:
        sizes.setdefault(image.target.fdes[start]['end'] - start, []).append(start)
    for obj in build.objects:
        for _, sec, offset, size in obj.functions():
            for start in sizes.get(size, ()):
                body, fields = obj.body(sec, offset, size)
                code = image.target.body(start, size)
                if not (uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code)):
                    continue
                for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
                    _, what, owner, value, length = obj.syms[index]
                    if not offset <= at < offset + size or kind != placer.PC32 or not 0 < owner < len(obj.sh) or \
                            not obj.section_name(owner).startswith(DATA):
                        continue
                    first, last = piece(obj, owner, value, length, what, add)
                    field = at - offset
                    base = start + field + struct.unpack_from('<i', code, field)[0] - add - value + first
                    raw, slots, names = bytearray(obj.section(owner)[first:last]), [], []
                    ok = bool(raw) and image.section(base, len(raw)) is not None
                    table = False
                    for place, (how, to, plus) in sorted(obj.relocations(owner).items()):
                        if not ok or not first <= place < last:
                            continue
                        inside, target = place - first, obj.syms[to]
                        if how == placer.PC32 and target[2] == sec:
                            table = True
                            raw[inside:inside + 4] = struct.pack(
                                '<i', start - offset + target[3] + plus - base - inside)
                        elif how == placer.ABS64 and base + inside in image.pointer:
                            goal = image.pointer[base + inside]
                            slots.append({'offset': inside, 'kind': RELATIVE, 'width': 8, 'addend': goal})
                            names.append(slot_name(obj, to, plus))
                            ok = slot_equal(image, build, obj, to, plus, goal)
                        else:
                            ok = False
                    # One section can hold several tables; the code names the start of each.
                    starts_at = sorted({obj.syms[i][3] + (plus + 4 if obj.syms[i][1] == placer.SECTION else 0) - first
                                        for a, (how, i, plus) in obj.relocations(sec).items()
                                        if offset <= a < offset + size and how == placer.PC32 and
                                        obj.syms[i][2] == owner}) if table else []
                    if ok and image.read(base, len(raw)) == raw and any(
                            not any(s['offset'] <= i < s['offset'] + 8 for s in slots) for i in range(len(raw))):
                        item = {'address': base, 'size': len(raw), 'section': image.section(base, len(raw)),
                                'kind': 'jump table' if table else 'pointers' if slots else 'bytes',
                                'window': hex(start), 'field': field, 'operand': base - first + value + add,
                                'body': raw.hex(), 'relocations': slots, 'names': names,
                                'tables': starts_at}
                        key = (item['window'], field)
                        have = found.get(base)
                        if not have or (-item['size'], key) < (-have['size'], (have['window'], have['field'])):
                            found[base] = item
    return found


def job(args):
    here, module, name, turn, scratch = args
    sys.path.insert(0, here)
    packet = __import__(module)
    make, program, starts = packet.HARNESSES[name]
    home, out = Path(scratch) / f'{name}-{turn}-home', Path(scratch) / f'{name}-{turn}'
    home.mkdir()
    out.mkdir()
    try:
        folders = make(out, closure.environment(home))
        paths = sorted({p for f in folders for p in sorted(Path(f).rglob('*.o'))
                        if re.match(program, p.name) and 'no-opt' not in p.name})
        require(paths, f'{name}: no objects of {program}')
        return items(Image(), placer.Build([p.read_bytes() for p in paths], placer.library()), starts)
    finally:
        shutil.rmtree(out)


def rebuild(here, module, harnesses):
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch, \
            ProcessPoolExecutor(int(os.environ.get('CLOSURE_PARALLEL', '5')),
                                multiprocessing.get_context('spawn')) as pool:
        done = list(pool.map(job, [(str(here), module, n, t, scratch) for t in 'ab' for n in harnesses]))
    half, merged = len(harnesses), {}
    require(done[:half] == done[half:], 'the two builds differ')
    for name, part in zip(harnesses, done[:half]):
        for base, item in part.items():
            if base not in merged or item['size'] > merged[base]['size']:
                merged[base] = dict(item, harness=name)
    return merged


def verdict(image, row, body):
    """Raise ValueError unless the item is what its window names and equals #115."""
    where, size = f"{row['address']:#x}", row['size']
    require(image.section(row['address'], size) == row['section'], f'{where}: section')
    require(len(body) == size and image.read(row['address'], size) == body, f'{where}: bytes differ from #115')
    start = int(row['window'], 16)
    fde = image.target.fdes.get(start)
    require(fde and start + row['field'] + 4 <= fde['end'], f'{where}: field outside a function')
    code = image.target.body(start, fde['end'] - start)
    named = start + row['field'] + struct.unpack_from('<i', code, row['field'])[0]
    require(named == row['operand'], f'{where}: the window names {named + 4:#x}')
    slots = {r['offset']: r['addend'] for r in row['relocations']}
    real = {at - row['address']: add for at, add in
            ((a, image.pointer.get(a)) for a in range(row['address'], row['address'] + size)) if add is not None}
    require(slots == real, f'{where}: pointers differ from .rela.dyn')
    if row['kind'] == 'jump table':
        for at in range(0, size, 4):
            base = max((b for b in row['tables'] if b <= at), default=None)
            require(base is not None, f'{where}: entry before the first table')
            to = row['address'] + base + struct.unpack_from('<i', body, at)[0]
            require(start <= to < fde['end'], f'{where}: table entry leaves the function')


def controls(image, rows, data):
    def pick(kind):
        return next(r for r in rows if r['kind'] == kind)

    def attempt(name, row, body):
        try:
            verdict(image, row, body)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')

    def damaged(row, **change):
        return dict(copy.deepcopy(row), **change)

    def body(row):
        return data[row['offset']:row['offset'] + row['size']]
    first = rows[0]
    for kind in sorted({r['kind'] for r in rows}):
        row = pick(kind)
        attempt(f'{kind} bit', row, bytes([body(row)[0] ^ 1]) + body(row)[1:])
    attempt('address', damaged(first, address=first['address'] + 1), body(first))
    attempt('size', damaged(first, size=first['size'] - 1), body(first))
    attempt('operand', damaged(first, operand=first['operand'] ^ 1), body(first))
    attempt('field', damaged(first, field=first['field'] ^ 1), body(first))
    attempt('section', damaged(first, section='.data'), body(first))
    slotted = [r for r in rows if r['relocations']]
    if slotted:
        slots = copy.deepcopy(slotted[0]['relocations'])
        slots[0]['addend'] ^= 1
        attempt('pointer addend', damaged(slotted[0], relocations=slots), body(slotted[0]))
        attempt('pointer missing', damaged(slotted[0], relocations=[]), body(slotted[0]))


def registered(root, shard):
    """Extents of every registered data window outside this packet's shard."""
    import byte_progress
    rows = byte_progress.load_registry(root).get('data_windows', []) + \
        byte_progress.load_registry(root, 'research/data-windows.json')['data_windows']
    return sorted((w['address'], w['address'] + w['size']) for w in rows
                  if w.get('target') == 'node115' and not w['id'].startswith(shard))


def shard_text(here, component, prefix, rows, dependency):
    folder, out = Path(here).relative_to(ROOT), []
    for i, r in enumerate(rows):
        digest = r['sha256']
        record = {'id': f"{prefix}-{r['address']:x}", 'target': 'node115', 'component': component,
                  'label': f"{r['kind']} named by {r['window']}+{r['field']:#x}: {r['text']}", 'section': r['section'],
                  'address': r['address'], 'size': r['size'], 'target_body_sha256': digest,
                  'source': {'path': f'{folder}/compiled.bin', 'encoding': 'binary', 'offset': r['offset'],
                             'length': r['size'], 'body_sha256': digest},
                  'source_kind': 'rustc 1.95.0 object data; jump table entries computed at #115 addresses',
                  'boundary_basis': 'Complete compiled symbol, constant, string or input section, named by a PC32 field '
                                    'of a function whose code equals #115',
                  'evidence': f'{folder}/records.json',
                  'relocations': {'path': f'{folder}/records.json', 'pointer': [i, 'relocations']}
                  if r['relocations'] else None}
        if dependency(r):
            record['dependency'] = dependency(r)
        out.append(record)
    return json.dumps({'schema_version': 1, 'windows': [], 'data_windows': out}, indent=1) + '\n'


def main(here, module, component, shard, prefix, harnesses, dependency, argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true', help='also run the corruption controls')
    ap.add_argument('--rebuild', action='store_true', help='compile twice and require records.json')
    ap.add_argument('--write', action='store_true', help='--rebuild, then write records, compiled.bin and the shard')
    args = ap.parse_args(argv)
    here, shard = Path(here), ROOT / shard
    path, binary = here / 'records.json', here / 'compiled.bin'
    if args.rebuild or args.write:
        built = rebuild(here, module, harnesses)
        print(f'{len(harnesses)} harnesses built twice, registry-free, empty CARGO_HOME: {len(built)} equal items')
        if args.write:
            taken, rows, blob = registered(ROOT, prefix), [], b''
            for base, item in sorted(built.items()):
                end = base + item['size']
                if any(a < end and base < b for a, b in taken) or rows and \
                        base < rows[-1]['address'] + rows[-1]['size']:
                    continue
                body = bytes.fromhex(item['body'])
                text = body.rstrip(b'\0') if item['kind'] == 'bytes' else b''
                rows.append({**{k: v for k, v in item.items() if k != 'body'}, 'offset': len(blob),
                             'sha256': sha(body), 'text': ascii(text[:60].decode('latin-1')) if text else
                             f"{item['size']} bytes"})
                blob += body
            path.write_text(json.dumps(rows, indent=1) + '\n')
            binary.write_bytes(blob)
            shard.write_text(shard_text(here, component, prefix, rows, dependency))
        data = binary.read_bytes()
        for row in json.loads(path.read_text()):
            same = built.get(row['address'])
            require(same and bytes.fromhex(same['body']) == data[row['offset']:row['offset'] + row['size']]
                    and all(same[k] == row[k] for k in ('size', 'kind', 'window', 'field', 'relocations', 'names', 'tables', 'harness')),
                    f"{row['address']:#x}: the rebuild does not give this item")
        print('rebuilt items equal records.json')
    rows, data, image = json.loads(path.read_text()), binary.read_bytes(), Image()
    require(sum(r['size'] for r in rows) == len(data), 'compiled.bin length')
    for row in rows:
        body = data[row['offset']:row['offset'] + row['size']]
        require(sha(body) == row['sha256'], f"{row['address']:#x}: digest")
        verdict(image, row, body)
    require(shard.read_text() == shard_text(here, component, prefix, rows, dependency), 'the shard is not records.json')
    count = {}
    for r in rows:
        n, b = count.get(r['kind'], (0, 0))
        count[r['kind']] = n + 1, b + r['size']
    print(f'{len(rows)} data items, {len(data)} bytes, equal #115: ' +
          ', '.join(f'{k} {n} ({b} bytes)' for k, (n, b) in sorted(count.items())))
    if args.self_test:
        controls(image, rows, data)
    return 0
