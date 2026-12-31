#!/usr/bin/env python3
"""Compare compiled transport functions with node #115 (static only; nothing built here is linked or run).

  verify.py --collect NAME DIR   read the post-LTO objects of build NAME from the objects below DIR into compiled/NAME.json
  verify.py --again NAME DIR     the same for a second build: fail if its functions, fields, tables or contents differ
  verify.py --write              place every relocation field, write records.json and placed.bin
  verify.py --check              recompute both files and the comparisons; fail on any difference
  verify.py --self-test          corruption controls
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import foundation_lsda_call_site as lsda  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC32, PLT32, GOTPCREL, GOTTPOFF, ABS64 = 2, 4, 9, 22, 1
KIND = {PC32: 'pc32', PLT32: 'plt32', GOTPCREL: 'gotpcrel', GOTTPOFF: 'gottpoff'}
CASES = json.loads((HERE / 'cases.json').read_text())
sha = lambda b: hashlib.sha256(b).hexdigest()


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Elf:
    def __init__(self, data):
        self.data = data
        shoff, = struct.unpack_from('<Q', data, 40)
        size, count, strndx = struct.unpack_from('<HHH', data, 58)
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * size) for i in range(count)]
        self.names = [self.cstr(self.sections[strndx][4] + s[0]) for s in self.sections]

    def cstr(self, at):
        return self.data[at:self.data.index(b'\0', at)].decode()

    def blob(self, i):
        s = self.sections[i]
        return bytes(s[5]) if s[1] == 8 else self.data[s[4]:s[4] + s[5]]

    def symbols(self, kind):
        i = next((i for i, s in enumerate(self.sections) if s[1] == kind), None)
        if i is None:
            return []
        strings = self.sections[self.sections[i][6]][4]
        rows = struct.iter_unpack('<IBBHQQ', self.blob(i))
        return [(self.cstr(strings + n), info, sec, value, size) for n, info, _, sec, value, size in rows]

    def relocations(self, section):
        out = []
        for i, s in enumerate(self.sections):
            if s[1] == 4 and s[7] == section:
                out += [(o, info & 0xffffffff, info >> 32, a) for o, info, a in struct.iter_unpack('<QQq', self.blob(i))]
        return sorted(out)


class Node:
    def __init__(self):
        data = NODE.read_bytes()
        assert sha(data) == SHA, 'wrong target'
        self.elf = e = Elf(data)
        self.sec = {n: s for n, s in zip(e.names, e.sections)}
        eh, gx = self.sec['.eh_frame'], self.sec['.gcc_except_table']
        _, rows = lsda.walk_eh_frame(e.blob(e.names.index('.eh_frame')), eh[3])
        self.fde = {r['entry']: r for r in rows}
        self.gx = (e.blob(e.names.index('.gcc_except_table')), gx[3])
        dyn, self.slot = e.symbols(11), {}
        for name in ('.rela.dyn', '.rela.plt'):
            for o, info, a in struct.iter_unpack('<QQq', e.blob(e.names.index(name))):
                self.slot[o] = dyn[info >> 32][0] if info & 0xffffffff in (1, 6, 7) else a

    def section(self, va):
        return next((n for n, s in self.sec.items() if s[2] & 2 and s[3] <= va < s[3] + s[5] and s[3]), '?')

    def read(self, va, size):
        s = self.sec[self.section(va)]
        return self.elf.data[s[4] + va - s[3]:][:size]

    def text(self, va, size):
        return self.read(va, size).decode('utf-8', 'replace')

    def rows(self, va):
        f = self.fde[va]
        if not (f['lsda'] and f['lsda']['value']):
            return []
        return [[r['start_offset'], r['byte_length'], r['landing_pad'], r['action']]
                for r in lsda.decode_lsda(self.gx[0], f['lsda']['value'], self.gx[1])['call_sites']]


def instruction_ends(code):
    import capstone
    return [i.address + i.size for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(code, 0)]


def plain(name):
    """A compiled name without its hash."""
    name = re.sub(r'\.llvm\.\d+$', '', name)
    return re.sub(r'17h[0-9a-f]{16}E$', 'E', name)


# ---------------------------------------------------------------- objects
def archive(path):
    """The ELF members of an rlib."""
    data, at = path.read_bytes(), 8
    while at + 60 <= len(data):
        size = int(data[at + 48:at + 58])
        member = data[at + 60:at + 60 + size]
        if member[:4] == b'\x7fELF':
            yield member
        at += 60 + size + size % 2


def collect(name, folder, again=False):
    paths = sorted(p for p in Path(folder).rglob('*.o') if 'no-opt' not in p.name)
    objects = [Elf(b) for b in (p.read_bytes() for p in paths) if b[:4] == b'\x7fELF' and struct.unpack_from('<HH', b, 16) == (1, 62)]
    wanted = {s[0] for e in objects for s in e.symbols(2) if s[0] and not s[2]}
    lib = Path(subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True, check=True).stdout.strip())
    for path in sorted((lib / 'lib/rustlib/x86_64-unknown-linux-gnu/lib').glob('lib*.rlib')):   # the shipped standard library
        for member in archive(path):
            if any(w.encode() in member for w in wanted if '3std' in w or '4core' in w or '5alloc' in w):
                e = Elf(member)
                if any(s[2] and s[0] in wanted for s in e.symbols(2)):
                    objects.append(e)
    tables = [e.symbols(2) for e in objects]
    defined = {s[0]: (e, s) for e, t in zip(objects, tables) for s in t if s[2] not in (0, 0xfff1, 0xfff2) and s[0] and s[1] & 15 != 3 and s[1] >> 4}

    def body(e, t, s):
        blob = e.blob(s[2])[s[3]:s[3] + s[4]]
        rel = [(o - s[3], k, t[i], a) for o, k, i, a in e.relocations(s[2]) if s[3] <= o < s[3] + s[4]]
        return blob, rel

    def content(e, t, section, at, depth=0):
        """Bytes of the named data at `at`; nested pointers are followed once."""
        blob, rel = e.blob(section), e.relocations(section)
        out = dict(section=re.sub(r'\.\d+$', '', e.names[section]), offset=at, bytes=blob[at:at + 256].hex(), pointers=[])
        for o, k, i, a in rel:
            if at <= o < at + 256:
                s, p = t[i], dict(at=o - at, kind=k)
                if k == ABS64 and s[2] and s[2] < 0xff00 and depth == 0 and s[1] & 15 != 2 and not e.names[s[2]].startswith('.text'):
                    p['text'] = e.blob(s[2])[s[3] + a:][:256].hex()
                else:
                    p.update(symbol=plain(s[0] or e.names[s[2]]), addend=a)
                    if s[2] and e.names[s[2]].startswith('.text'):
                        p['code'] = [e.names[s[2]], s[3] + a]
                out['pointers'].append(p)
        return out

    done = {}
    for case in CASES:
        if case['build'] != name:
            continue
        hits = [(e, t, s) for e, t in zip(objects, tables) for s in t if s[2] and s[1] & 15 == 2 and s[4] and re.search(case['symbol'], s[0])]
        if len(hits) > 1:                                          # several instances of one generic function
            code = lambda h: h[0].blob(h[2][2])[h[2][3]:h[2][3] + h[2][4]]
            hits = [h for h in hits if (sha(code(h)) == case['body'] if 'body' in case else h[2][4] == case['size'])]
            hits = hits[case.get('nth', 0):][:1]                   # payloads of the same size give the same code
        assert len(hits) == 1, (case['symbol'], len(hits))
        e, t, s = hits[0]
        blob, rel = body(e, t, s)
        fields, ends = [], instruction_ends(blob)
        for o, k, sym, a in rel:
            rest = next(x for x in ends if x > o) - o - 4              # bytes of an immediate after the field
            a += rest
            f = dict(offset=o, kind=k, addend=a, rest=rest, symbol=sym[0] or e.names[sym[2]])
            where = (e, t, sym)
            if sym[0] in defined and not sym[2]:
                x, y = defined[sym[0]]
                where = (x, tables[objects.index(x)], y)
            x, u, y = where
            if y[2] and y[2] < 0xff00:
                at = y[3] + a + 4
                if x.names[y[2]].startswith('.text'):
                    fn = next((z for z in u if z[1] & 15 == 2 and z[2] == y[2] and z[3] == at and z[4]), None)
                    if fn:
                        b, r = body(x, u, fn)
                        f['code'] = dict(name=plain(fn[0]), size=len(b), body=b.hex(), masked=[[p, 4 if q != ABS64 else 8] for p, q, _, _ in r])
                elif not x.names[y[2]].startswith(('.tdata', '.tbss')):
                    f['data'] = content(x, u, y[2], at)
            fields.append(f)
        gx = next((i for i, n in enumerate(e.names) if n == '.gcc_except_table.' + s[0]), None)
        rows = [] if gx is None else [[r['start_offset'], r['byte_length'], r['landing_pad'], r['action']] for r in lsda.decode_lsda(e.blob(gx), 0, 0)['call_sites']]
        eh = e.names.index('.eh_frame')
        frames = {o: (i, a) for o, k, i, a in e.relocations(eh)}
        cfi = None
        blob_eh = e.blob(eh)
        at = 0
        while at < len(blob_eh):
            n, cie = struct.unpack_from('<II', blob_eh, at)
            if n == 0:
                break
            if cie and at + 8 in frames:
                i, a = frames[at + 8]
                if t[i][2] == s[2] and t[i][3] + a == s[3]:
                    aug = blob_eh[at + 16]
                    cfi = blob_eh[at + 17 + aug:at + 4 + n].hex()
            at += 4 + n
        done[case['address']] = dict(name=s[0], section=e.names[s[2]], size=s[4], body=blob.hex(), fields=fields, call_sites=rows, cfi=cfi)
    out = HERE / 'compiled'
    out.mkdir(exist_ok=True)
    if again:
        first = json.loads((out / f'{name}.json').read_text())
        assert first == json.loads(json.dumps(done)), f'{name}: the second build differs from the first'
        print(name, 'second build equal to the first:', {k: v['size'] for k, v in done.items()})
        return
    (out / f'{name}.json').write_text(json.dumps(done, indent=1) + '\n')
    print(name, {k: v['size'] for k, v in done.items()})


# ---------------------------------------------------------------- comparison
def strip(cfi):
    return re.sub(r'(00)*$', '', cfi) if len(cfi) % 2 == 0 else cfi


def target_cfi(node, va):
    f = node.fde[va]
    s = node.sec['.eh_frame']
    raw = node.elf.data[s[4]:s[4] + s[5]]
    at = f['record_offset']
    n, = struct.unpack_from('<I', raw, at)
    return raw[at + 17 + raw[at + 16]:at + 4 + n].hex()


def tail(path):
    return re.sub(r'^.*/(?=[^/]+/src/|library/)', '', re.sub(r'/vendor/|/z_vendor/', '/', path))


def same_text(a, b):
    """Two source paths: equal text, or the same file of the same crate (release suffix of the folder left out)."""
    norm = lambda p: re.sub(r'^([A-Za-z_][\w-]*?)-\d+\.\d+[^/]*/', r'\1/', tail(p))
    return a == b or norm(a) == norm(b)


def data_check(node, start, got, dest, size):
    """Compare the compiled content behind a data field with #115: '' or the first difference."""
    raw = bytes.fromhex(got['bytes'])
    ptr = {p['at']: p for p in got['pointers']}
    if got['section'].startswith('.rodata') and ptr:            # jump table: every entry leads to the same code offset
        n = 0
        while 4 * n in ptr and ptr[4 * n]['kind'] == PC32 and 'code' in ptr[4 * n]:
            here = dest + struct.unpack('<i', node.read(dest + 4 * n, 4))[0] - start
            if here != ptr[4 * n]['code'][1] - 4 * n:
                return f'jump table entry {n}: {here:#x} against {ptr[4 * n]["code"][1] - 4 * n:#x}'
            n += 1
        return '' if n else 'no table entry compared'
    if size == 24 and 0 in ptr and 'text' in ptr[0]:             # core::panic::Location
        length, line, col = struct.unpack_from('<QII', raw, 8)
        n2, line2, col2 = struct.unpack('<QII', node.read(dest + 8, 16))
        a, b = bytes.fromhex(ptr[0]['text'])[:length].decode(), node.text(node.slot[dest], n2)
        a, b = a.rstrip('\0'), b.rstrip('\0')
        if (line, col) != (line2, col2) or not same_text(a, b):
            return f'Location {tail(a)}:{line}:{col} against {tail(b)}:{line2}:{col2}'
        return ''
    data = node.read(dest, size)
    for i in range(0, size):
        p = next((q for q in ptr.values() if q['at'] <= i < q['at'] + 8), None)
        if p is None and raw[i:i + 1] != data[i:i + 1]:
            return f'byte {i} differs'
    return ''


def windows():
    code, data = [], []
    for index, out in (('research/byte-windows.json', code), ('research/data-windows.json', data)):
        top = json.loads((ROOT / index).read_text())
        for part in [top] + [json.loads((ROOT / p).read_text()) for p in top.get('shards', [])]:
            for w in (part.get('windows') or []) + (part.get('data_windows') or []):
                if w.get('target', 'node115') == 'node115':
                    a = w['start'] if 'start' in w else w['address']
                    out.append((a, w['end'] if 'end' in w else a + w['size'], w['id']))
    return code, data


def place(node, case, built, reg):
    start, size = int(case['address'], 0), case['size']
    target, body = node.read(start, size), bytearray.fromhex(built['body'])
    problems = []
    if node.fde[start]['range'] != size or len(body) != size:
        problems.append(f'length {len(body)} of {size}')
        return dict(address=case['address'], problems=problems), b''
    if built['call_sites'] != node.rows(start):
        problems.append('call-site table differs')
    if strip(built['cfi']) != strip(target_cfi(node, start)):
        problems.append('frame instructions differ')
    forward, back, mask, records = {}, {}, set(), []
    for f in built['fields']:
        o, kind = f['offset'], f['kind']
        assert kind in KIND and body[o:o + 4] == bytes(4), (hex(o), kind)
        value, = struct.unpack_from('<i', target, o)
        r = dict(offset=o, kind=KIND[kind], symbol=f['symbol'], addend=f['addend'])
        if kind == GOTTPOFF:                                      # the static linker turns the load into mov reg, imm32
            rex, op, modrm = body[o - 3:o]
            assert op == 0x8b and rex in (0x48, 0x4c) and modrm & 0xc7 == 5
            body[o - 3:o] = bytes([0x49 if rex == 0x4c else 0x48, 0xc7, 0xc0 | modrm >> 3 & 7])
            mask.update(range(o - 3, o))
            dest, r['target'], r['basis'] = value, f'tpoff {value}', 'read from #115'
        else:
            pointed = dest = start + o + 4 + f['rest'] + value     # what the instruction addresses
            r['target'] = hex(dest)
            if kind == GOTPCREL:
                pointed = node.slot.get(dest)
                r['slot'] = pointed if isinstance(pointed, str) else hex(pointed)
            r['basis'] = 'read from #115'
            if isinstance(pointed, str):
                r['basis'] = 'import name'
                if pointed != f['symbol']:
                    problems.append(f'+{o:#x} import {pointed} for {f["symbol"]}')
            else:
                r['reaches'] = hex(pointed)
                section = node.section(pointed)
                stub = node.read(pointed, 6) if section.startswith('.plt') else b''
                if stub:
                    name = node.slot[pointed + 6 + struct.unpack_from('<i', stub, 2)[0]]
                    r['window'], r['basis'] = 'import ' + str(name), 'import name'
                    if name != f['symbol']:
                        problems.append(f'+{o:#x} stub {name} for {f["symbol"]}')
                else:
                    if reg:
                        rows = [w for w in reg[0 if section == '.text' else 1] if w[0] <= pointed < w[1]]
                        r['window'] = rows[0][2] if rows else None
                        if section == '.text' and rows and rows[0][0] != pointed:
                            problems.append(f'+{o:#x} leads inside {rows[0][2]}')
                        size2 = min(rows[0][1] - pointed, 256) if rows else 0
                        r['window_size'] = size2
                    if 'code' in f and section == '.text':
                        c = f['code']
                        full = node.fde.get(pointed, {}).get('range')
                        b, u = bytes.fromhex(c['body']), node.read(pointed, c['size'])
                        hidden = {i for p, n in c['masked'] for i in range(p, p + n)}
                        if full == c['size'] and all(b[i] == u[i] for i in range(c['size']) if i not in hidden):
                            r['basis'] = 'compiled body equal outside its fields'
                        else:
                            r['content'] = f'compiled {c["name"][:60]} has {c["size"]} bytes, #115 {full}'
                    elif 'data' in f and section != '.text':
                        size2 = r.get('window_size') or 1
                        diff = data_check(node, start, f['data'], pointed, size2)
                        r['basis'] = 'read from #115' if diff else 'compiled content equal'
                        if diff:
                            r['content'] = diff
        key = (KIND[kind], f['symbol'])
        dest -= f['addend'] + 4 if kind != GOTTPOFF else 0        # start of the named item
        if forward.setdefault(key, dest) != dest:
            problems.append(f'+{o:#x} {f["symbol"]} has two destinations')
        if back.setdefault((KIND[kind], dest), key) != key:
            problems.append(f'+{o:#x} {dest:#x} has two names')
        struct.pack_into('<i', body, o, value)
        mask.update(range(o, o + 4))
        records.append(r)
    outside = [i for i in range(size) if i not in mask and body[i] != target[i]]
    if outside:
        problems.append(f'{len(outside)} bytes differ outside the fields, first +{outside[0]:#x}')
    raw = bytes.fromhex(built['body'])
    count = {}
    for r in records:
        count[r['basis']] = count.get(r['basis'], 0) + 1
    return dict(address=case['address'], size=size, build=case['build'], compiled_name=built['name'], compiled_sha256=sha(raw),
                placed_sha256=sha(bytes(body)), target_sha256=sha(target), equal_before_placement=sum(a == b for a, b in zip(raw, target)),
                equal_outside_fields=size - len(mask) - len(outside), bytes_outside_fields=size - len(mask), call_sites=len(built['call_sites']),
                fields=len(records), basis=count, problems=problems, records=records), bytes(body)


def run(reg, compiled=None):
    node = Node()
    compiled = compiled or {p.stem: json.loads(p.read_text()) for p in sorted((HERE / 'compiled').glob('*.json'))}
    rows, blob = [], b''
    for case in CASES:
        row, body = place(node, case, compiled[case['build']][case['address']], reg)
        row['offset'] = len(blob)
        blob += body
        rows.append(row)
    return node, compiled, rows, blob


def show(rows):
    for r in rows:
        print(f"{r['address']} {r.get('size')} bytes, build {r.get('build')}: {r.get('equal_outside_fields')}/{r.get('bytes_outside_fields')} equal outside "
              f"{r.get('fields')} fields, {r.get('call_sites')} call sites, basis {r.get('basis')}, problems {r['problems']}")
        for f in r.get('records', []):
            if f.get('content'):
                print(f"   +{f['offset']:#x} {f['target']} {f['content']}")
            if 'window' in f and f['window'] is None:
                print(f"   +{f['offset']:#x} {f['target']} has no registered window")


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--collect', nargs=2)
    p.add_argument('--again', nargs=2)
    for n in ('write', 'check', 'self-test'):
        p.add_argument('--' + n, action='store_true')
    a = p.parse_args()
    if a.collect:
        return collect(*a.collect)
    if a.again:
        return collect(*a.again, again=True)
    if a.write:
        _, _, rows, blob = run(windows())
        show(rows)
        (HERE / 'records.json').write_text(json.dumps(dict(target=SHA, functions=rows), indent=1) + '\n')
        (HERE / 'placed.bin').write_bytes(blob)
        return
    old = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)['functions']
    if a.check:
        _, _, rows, blob = run(windows())
        show(rows)
        assert blob == (HERE / 'placed.bin').read_bytes(), 'placed.bin differs'
        drop = lambda rs: [{**r, 'records': [{k: v for k, v in f.items() if k not in ('window', 'window_size')} for f in r['records']]} for r in rs]
        assert drop(rows) == drop(old), 'records.json differs'
        node = Node()
        for r in rows:
            assert not r['problems'] and r['placed_sha256'] == r['target_sha256'], r['address']
        print(f'{len(rows)} functions, {len(blob)} bytes equal #115 after placement, {sum(r["fields"] for r in rows)} fields')
    if a.self_test:
        _, compiled, rows, _ = run(None)
        assert all(not r['problems'] for r in rows)
        bad = 0
        for case, r in zip(CASES, rows):
            built = compiled[case['build']][case['address']]
            node = Node() if case is CASES[0] else node
            fields = {i for f in built['fields'] for i in range(f['offset'], f['offset'] + 4)}
            step = max(1, case['size'] // 40)
            for i in [i for i in range(0, case['size'], step) if i not in fields]:
                b = bytearray.fromhex(built['body'])
                b[i] ^= 1
                try:
                    got, _ = place(node, case, {**built, 'body': b.hex()}, None)
                    assert got['problems'], hex(i)
                except AssertionError as e:
                    assert not str(e).startswith('0x'), e
                bad += 1
            for change in (dict(call_sites=built['call_sites'][:-1] or [[0, 1, 0, 0]]), dict(cfi='0e10' + built['cfi']), dict(body=built['body'][:-2])):
                assert place(node, case, {**built, **change}, None)[0]['problems'], change.keys()
                bad += 1
            two = [dict(f) for f in built['fields']]                # one name for two places
            i, j = next((i, j) for i in range(len(two)) for j in range(i) if r['records'][i]['target'] != r['records'][j]['target']
                        and GOTTPOFF not in (two[i]['kind'], two[j]['kind']))
            for k in (i, j):
                two[k].update(symbol='one name', kind=PLT32, addend=two[j]['addend'])
            assert place(node, case, {**built, 'fields': two}, None)[0]['problems'], 'swapped names'
            bad += 1
        print(f'self-test: {bad} corrupted inputs rejected')


if __name__ == '__main__':
    main()
