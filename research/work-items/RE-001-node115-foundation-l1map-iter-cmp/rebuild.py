#!/usr/bin/env python3
'''Rebuild this packet's functions and compare them with node #115. Static: the captured node is never run.

  rebuild.py --check      compile probe/, extract every function in spec.json, require the committed records
  rebuild.py --write      the same, but write bodies.bin and records.json
  rebuild.py --recorded   no compiler: recheck committed bodies and records against the ELF, with negative controls
'''
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SPEC = json.loads((HERE / 'spec.json').read_text(encoding="utf-8"))
WIDTH = {1: 8, 2: 4, 4: 4, 9: 4, 41: 4, 42: 4}
DATA = {}  # name: (object, symbol) for data that another object of the build defines
FIELD = ('offset', 'kind', 'width', 'addend')


def need(ok, why):
    if not ok:
        raise SystemExit('FAILED: ' + why)


class Elf:
    '''The few ELF64 tables used here: sections, symbols, relocations.'''
    def __init__(self, data):
        self.d = data
        off, = struct.unpack_from('<Q', data, 0x28)
        n, stri = struct.unpack_from('<HH', data, 0x3c)
        self.s = [struct.unpack_from('<IIQQQQIIQQ', data, off + 64 * i) for i in range(n)]
        self.names = [self.text(self.s[stri][4] + s[0]) for s in self.s]

    def text(self, o):
        return self.d[o:self.d.index(0, o)].decode()

    def body(self, i):
        s = self.s[i]
        return b'' if s[1] == 8 else self.d[s[4]:s[4] + s[5]]

    def symbols(self, i):
        s = self.s[i]
        for k in range(s[5] // 24):
            name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', self.d, s[4] + 24 * k)
            yield self.text(self.s[s[6]][4] + name), info, shndx, value, size

    def relas(self, i):
        s = self.s[i]
        for k in range(s[5] // 24):
            o, info, add = struct.unpack_from('<QQq', self.d, s[4] + 24 * k)
            yield o, info & 0xffffffff, info >> 32, add


class Object(Elf):
    def __init__(self, data):
        super().__init__(data)
        tab = [i for i, s in enumerate(self.s) if s[1] == 2]
        self.sym = list(self.symbols(tab[0])) if tab else []
        self.rel = {s[7]: list(self.relas(i)) for i, s in enumerate(self.s) if s[1] == 4}
        self.fn = {y[0]: y for y in self.sym if y[1] & 15 == 2 and 0 < y[2] < 0xff00 and y[4]}

    def function(self, name):
        _, _, sec, value, size = self.fn[name]
        rows = []
        for o, kind, idx, add in self.rel.get(sec, []):
            if value <= o < value + size:
                y = self.sym[idx]
                rows.append({'offset': o - value, 'kind': kind, 'width': WIDTH[kind], 'addend': add,
                             'symbol': y[0] or self.names[y[2]].removeprefix('.text.'), 'index': idx})
        return self.body(sec)[value:value + size], rows


class Node(Elf):
    def __init__(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        need(hashlib.sha256(data).hexdigest() == SHA, 'target digest')
        super().__init__(data)
        self.fde = {r['start']: r for r in fde_extents(data)[1]}
        i = self.names.index('.dynsym')
        dyn = [y[0] for y in self.symbols(i)]
        self.slot = {}
        for i, s in enumerate(self.s):
            if s[1] == 4:
                for o, kind, idx, add in self.relas(i):
                    self.slot[o] = add if kind == 8 else dyn[idx]

    def at(self, va, n):
        for s in self.s:
            if s[2] & 2 and s[1] != 8 and s[3] <= va < s[3] + s[5]:
                return self.d[va - s[3] + s[4]:va - s[3] + s[4] + n]
        return None


def same_data(node, obj, index, offset, va, depth=0):
    '''Compare the object data a field points at with the target data, following pointers.'''
    y = obj.sym[index]
    if y[2] == 0 and y[0] in DATA:
        obj, y = DATA[y[0]]
    if not 0 < y[2] < 0xff00:
        return 'external'
    body = obj.body(y[2])
    begin = y[3] + offset
    if depth > 3 or not 0 <= begin < max(len(body), 1):
        return 'not compared'
    end = y[3] + y[4] if y[4] else len(body)
    want = node.at(va, end - begin)
    if want is None:
        return 'differs'
    mine = bytearray(body[begin:end])
    for o, kind, idx, add in obj.rel.get(y[2], []):
        if not begin <= o < end:
            continue
        if kind != 1:
            return 'not compared'
        mine[o - begin:o - begin + 8] = want[o - begin:o - begin + 8]
        dest = node.slot.get(va + o - begin)
        if not isinstance(dest, int):
            return 'differs'
        if not obj.names[obj.sym[idx][2]].startswith('.text'):
            if same_data(node, obj, idx, add, dest, depth + 1) == 'differs':
                return 'differs'
    return 'equal' if bytes(mine) == want else 'differs'


def resolve(node, obj, rows, body, start):
    '''Where each field of the target points, and what could be checked about it.'''
    out = []
    for r in rows:
        value, = struct.unpack_from('<i', body, r['offset'])
        va = start + r['offset'] + value - r['addend']
        shndx = obj.sym[r['index']][2]
        row = {k: r[k] for k in (*FIELD, 'symbol')}
        row['target'] = hex(va)
        if r['kind'] == 4:
            row['check'] = 'call to a complete function' if va in node.fde else 'call'
        elif r['kind'] in (9, 41, 42):
            dest = node.slot.get(va)
            row['got'], row['target'] = hex(va), hex(dest) if isinstance(dest, int) else dest
            if isinstance(dest, str):
                need(dest.split('@')[0] == r['symbol'], f'{start:#x}: import {dest} for ' + r['symbol'])
                row['check'] = 'same import'
            else:
                row['check'] = 'GOT to a complete function' if dest in node.fde else 'GOT to other code or data'
        elif 0 < shndx < 0xff00 and obj.names[shndx].startswith('.text'):
            row['check'] = 'function address' if va in node.fde else 'code address'
        else:
            # A RIP-relative field counts from its own end, so the object offset is the addend plus 4.
            va = start + r['offset'] + 4 + value
            row['target'] = hex(va)
            row['check'] = 'data ' + same_data(node, obj, r['index'], r['addend'] + 4, va)
        out.append(row)
    return out


def rustc(tmp):
    version = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True, check=True).stdout.strip()
    need(version == SPEC['compiler'], version)
    for crate in SPEC['crates']:
        command = ['rustc', '+1.95.0', *crate['flags'], '--crate-name', crate['name'], '-L', str(tmp),
                   '--out-dir', str(tmp), crate['source']]
        for name in crate.get('extern', []):
            command += ['--extern', f'{name}={tmp}/lib{name}.rlib']
        done = subprocess.run(command, cwd=HERE / 'probe', capture_output=True, text=True)
        need(done.returncode == 0, done.stderr[-3000:])


def build(node):
    with tempfile.TemporaryDirectory() as tmp:
        rustc(Path(tmp))
        objects = [Object(p.read_bytes()) for p in sorted(Path(tmp).glob('*.rcgu.o'))]
    find = {name: o for o in objects for name in o.fn}
    DATA.update({y[0]: (o, y) for o in objects for y in o.sym if y[0] and y[1] & 15 == 1 and 0 < y[2] < 0xff00})
    bodies, records = bytearray(), []
    for item in SPEC['functions']:
        users = [n for n in find if re.search(item['user'], n)]
        need(len(users) == 1, f'{len(users)} symbols for ' + item['user'])
        name = users[0]
        for step in item.get('callee', []):
            names = {r['symbol'] for r in find[name].function(name)[1] if re.search(step, r['symbol'])}
            need(len(names) == 1, f'{len(names)} callees {step} of ' + name)
            name, = names
        code, rows = find[name].function(name)
        for start in (int(x, 16) for x in item['targets']):
            fde = node.fde.get(start)
            need(fde and fde['end'] - start == len(code), f'{start:#x}: extent, source has {len(code)} bytes')
            body = node.at(start, len(code))
            result = compare(code, body, [{k: r[k] for k in FIELD} for r in rows])
            wrong = len(result['non_relocation_difference_offsets'])
            need(not wrong, f'{start:#x}: {wrong} differing bytes')
            records.append({
                'start': start, 'end': start + len(code), 'function': item['name'], 'symbol': name,
                'source_offset': len(bodies), 'source_body_sha256': hashlib.sha256(code).hexdigest(),
                'target_body_sha256': hashlib.sha256(body).hexdigest(),
                'raw_equal_bytes': result['raw_equal_bytes'], 'has_lsda': bool(fde['lsda']),
                'relocations': resolve(node, find[name], rows, body, start)})
        bodies += code
    return bytes(bodies), {'work_item': HERE.name, 'target_sha256': SHA, 'compiler': SPEC['compiler'], 'records': records}


def recorded(node, bodies, doc):
    need(doc['target_sha256'] == SHA, 'records digest')
    flips = shifts = size = raw = 0
    checks = {}
    for r in doc['records']:
        n, at, rel = r['end'] - r['start'], r['source_offset'], r['relocations']
        code, body = bodies[at:at + n], node.at(r['start'], n)
        need(node.fde[r['start']]['end'] == r['end'], f'{r["start"]:#x}: extent')
        need(hashlib.sha256(code).hexdigest() == r['source_body_sha256'], 'source digest')
        need(hashlib.sha256(body).hexdigest() == r['target_body_sha256'], 'target digest')
        good = compare(code, body, rel)
        need(good['relocation_qualified'] and good['raw_equal_bytes'] == r['raw_equal_bytes'], f'{r["start"]:#x}: bytes')
        masked = {i for x in rel for i in range(x['offset'], x['offset'] + x['width'])}
        bad = bytearray(code)
        bad[next(i for i in [*range(n // 2, n), *range(n)] if i not in masked)] ^= 1
        flips += not compare(bytes(bad), body, rel)['relocation_qualified']
        shifts += not compare(code, node.at(r['start'] + 1, n), rel)['relocation_qualified']
        size, raw = size + n, raw + r['raw_equal_bytes']
        for x in rel:
            checks[x['check']] = checks.get(x['check'], 0) + 1
    total = len(doc['records'])
    need(flips == shifts == total, 'a negative control passed')
    print(f'{total} functions, {size} bytes: {raw} raw-equal, '
          f'the other {size - raw} are inside {sum(checks.values())} relocation fields')
    print('fields: ' + ', '.join(f'{v} {k}' for k, v in sorted(checks.items())))
    print(f'negative controls rejected: {flips} bit flips, {shifts} one-byte shifts')


def main(mode):
    node = Node()
    if mode in ('--write', '--check'):
        bodies, doc = build(node)
        text = json.dumps(doc, indent=1) + chr(10)
        if mode == '--write':
            (HERE / 'bodies.bin').write_bytes(bodies)
            (HERE / 'records.json').write_text(text, encoding="utf-8")
        else:
            need(bodies == (HERE / 'bodies.bin').read_bytes(), 'rebuilt bodies differ')
            need(text == (HERE / 'records.json').read_text(encoding="utf-8"), 'rebuilt records differ')
            print('rebuilt bodies and records are identical to the committed ones')
    else:
        need(mode == '--recorded', 'usage: --check | --write | --recorded')
    recorded(node, (HERE / 'bodies.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(encoding="utf-8")))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '--recorded')
