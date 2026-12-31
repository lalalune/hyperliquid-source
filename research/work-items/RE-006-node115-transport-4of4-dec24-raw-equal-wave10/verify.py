#!/usr/bin/env python3
"""Placement of the last three open transport windows of node #115: verify.py [--self-test] [--rebuild] [--write]

No option: derive every field again and require records.json and rule.json, and that the filled bodies equal #115. --rebuild compiles
both sources twice, each with an empty CARGO_HOME, and requires the compiled bodies. --write stores the records.
Nothing captured or built is run.
"""
import argparse
from bisect import bisect_left, bisect_right
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import numpy as np

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

uc, require = closure.uc, closure.require
WAVE9 = WI / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave9'
CALL_ONCE = WI / 'RE-006-node115-transport-4of4-dec24-rate-buckets-call-once'
SOURCE = WI / 'RE-012-i3911-rate-buckets-new-4784130'
RATE = WI / 'RE-006-i3911-transport-dec24-rate-window-placement/records.json'
POLLS = WI / 'RE-012-node115-tcp-stream-polls/records.json'
TWIN, CLOSURES, RATES = 0x4773ef0, (0x1505980, 0x17409d0), 0x4784130
WINDOWS = {**{s: 'savep' for s in CLOSURES}, RATES: 'rate-buckets'}
MESSAGE = b'\x06savep '
GOTTPOFF, STEP = 22, 1 << 20
# Fields of the constructor that no rule places: {offset: a function of #115 with the code that the source names}.
READ = {37: 0x5cabde0, 400: 0x5cabde0, 846: 0x4335b10}


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Node:
    """#115 with the three windows overwritten by 0xCC."""

    def __init__(self, target):
        self.target, text = target, target.secs['.text']
        self.base, image = text['address'], bytearray(target.data[text['offset']:text['offset'] + text['size']])
        self.starts = sorted(target.fdes)
        for start in WINDOWS:
            image[start - self.base:self.end(start) - self.base] = b'\xcc' * (self.end(start) - start)
        self.text, self.md = bytes(image), Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

    def end(self, start):
        return self.target.fdes[start]['end']

    def body(self, start):
        return self.text[start - self.base:self.end(start) - self.base]

    def owner(self, address):
        start = self.starts[bisect_right(self.starts, address) - 1]
        return start if address < self.end(start) else None

    def code(self, start):
        """(body with its rip-relative and branch operands zeroed, their offsets)"""
        body, at = bytearray(self.body(start)), []
        for i in self.md.disasm(bytes(body), start):
            if i.disp_offset and i.disp_size == 4 and '[rip' in i.op_str:
                at.append(i.address - start + i.disp_offset)
            elif i.imm_offset and i.imm_size == 4 and (i.mnemonic == 'call' or i.mnemonic[0] == 'j'):
                at.append(i.address - start + i.imm_offset)
        return closure.masked(body, [(o, 4) for o in at]), at

    def copies(self, start):
        """All functions with the code of this one."""
        code, at = self.code(start)
        size, fields = len(code), [(o, 4) for o in at]
        return [s for s in self.starts if self.end(s) - s == size and closure.masked(self.body(s), fields) == code]

    def users(self, addresses):
        """{address: {function: number of its operands that reach the address}}, over every byte offset of .text"""
        wanted, out = np.array(sorted(addresses)), defaultdict(lambda: defaultdict(int))
        for shift in range(4):
            table = np.frombuffer(self.text, '<i4', (len(self.text) - shift) // 4, shift)
            for k in range(0, len(table), STEP):
                part = table[k:k + STEP].astype(np.int64)
                first = self.base + shift + 4 * k
                to = part + np.arange(len(part), dtype=np.int64) * 4 + first + 4
                for j in np.nonzero(np.isin(to, wanted))[0]:
                    owner = self.owner(first + 4 * int(j))
                    if owner is not None:
                        out[int(to[j])][owner] += 1
        return out


def neighbour(users, start):
    """The function nearest to start, itself excepted, that uses one of the copies, and the copies it uses."""
    order = sorted(users)
    i = bisect_left(order, start)
    around = [u for u in order[max(0, i - 1):i + 2] if u != start]
    near = min(around, key=lambda u: abs(u - start))
    return near, sorted(users[near])


def unit_fields(node, seeds):
    """Which copy of a library function a window uses: the one that its nearest other user uses.

    Returns {offset: {window: (to, user)}} and the record of the rule on all other users in the program.
    """
    family = {at: node.copies(seed) for at, seed in seeds.items()}
    seen, out, record = node.users({c for f in family.values() for c in f}), {}, {}
    for at, copies in family.items():
        users = defaultdict(set)
        for c in copies:
            for user in seen[c]:
                users[user].add(c)
        out[at] = {}
        for start in CLOSURES:
            near, used = neighbour(users, start)
            require(len(used) == 1, f'{start:#x}+{at}: the nearest user {near:#x} uses several copies')
            out[at][start] = (used[0], near)
        right = sum(neighbour(users, u)[1] == sorted(users[u]) for u in users if len(users[u]) == 1)
        single = sum(len(v) == 1 for v in users.values())
        record[str(at)] = {'copies': len(copies), 'users': single, 'rule_right': right}
    return out, record


def location(target, around):
    """The Location with the file, line and column of the build that lies among the constants of the same window.

    #115 has several such Locations, one per object. The linker keeps the constants of one object together, so the one
    between two constants that rate-window-placement placed for the window is taken. Returns (address, all addresses).
    """
    file, line, column = json.loads((CALL_ONCE / 'location.json').read_text())
    home, table = target.secs['.data.rel.ro'], target.secs['.rela.dyn']
    data, tail, found = target.data[home['offset']:home['offset'] + home['size']], struct.pack('<II', line, column), []
    raw = np.frombuffer(target.data, '<u8', table['size'] // 8, table['offset']).reshape(-1, 3)
    pointer = {int(r): int(a) for r, a in raw[raw[:, 1] == 8][:, ::2]}
    at = data.find(tail)
    while at != -1:
        place = home['address'] + at - 16
        if place in pointer and at >= 16:
            length = struct.unpack_from('<Q', data, at - 8)[0]
            if 0 < length < 512:
                name = CALL.read(target, pointer[place], length)
                if name.endswith(b'/library/' + file.encode()):
                    found.append(place)
        at = data.find(tail, at + 1)
    inside = [p for p in found if min(around) < p < max(around)]
    require(len(inside) == 1, f'{len(inside)} of {len(found)} Locations {file}:{line}:{column} among the constants')
    return inside[0], found


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALL = load(CALL_ONCE, 'rate_buckets_call_once')


def bodies():
    """The compiled bodies that the source packets store."""
    row = next(r for r in json.loads((WAVE9 / 'records.json').read_text()) if r['start'] == hex(TWIN))
    raw = (SOURCE / 'bodies.bin').read_bytes()
    require(closure.sha(raw) == json.loads((CALL_ONCE / 'records.json').read_text())[0]['body_sha256'],
            'the chosen spelling has the body of the source packet')
    return row, bytes.fromhex(row['body']), raw


def derive(node):
    target = node.target
    twin, small, large = bodies()
    local = [f['offset'] for f in twin['fields'] if f['rule'] != 'content']
    unit, record = unit_fields(node, {f['offset']: f['value'] + 4 for f in twin['fields'] if f['offset'] in local})
    rows = []
    for start in CLOSURES:
        fields = []
        for f in twin['fields']:
            row = {'offset': f['offset'], 'kind': f['kind'], 'symbol': f['symbol']}
            if f['offset'] in local:
                to, user = unit[f['offset']][start]
                fields.append(dict(row, rule='unit', to=to, user=user))
            else:
                fields.append(dict(row, rule='wave 9', to=f['value'] + 4))
        rows.append({'start': hex(start), 'bytes': len(small), 'body': small.hex(), 'fields': fields})
    old = next(r for r in json.loads(RATE.read_text())['records'] if r['start'] == RATES)
    fields = []
    for f in old['fields']:
        at = f['offset']
        row = {'offset': at, 'kind': f['kind'], 'symbol': f['symbol']}
        if f['equal']:
            fields.append(dict(row, rule='rate-window-placement: ' + f['rule'], to=f['value'] + 4))
        elif at == CALL.FIELD:
            to, copies = location(target, [x['value'] + 4 for x in old['fields'] if x['equal'] and 'data.rel.ro' in x['symbol']])
            fields.append(dict(row, rule='location', to=to, copies=copies))
        elif f['kind'] == GOTTPOFF:
            fields.append(dict(row, rule='tls', to=thread_local(f['symbol'])))
        else:
            to = RATES + at + 4 + struct.unpack('<i', target.body(RATES, len(large))[at:at + 4])[0]
            require(to in node.copies(READ[at]), f'{RATES:#x}+{at}: another function')
            fields.append(dict(row, rule='read', to=to))
    rows.append({'start': hex(RATES), 'bytes': len(large), 'body': large.hex(), 'fields': fields})
    return {'target_sha256': uc.SHA256, 'unit_rule': record, 'windows': rows}


def thread_local(symbol):
    """Offset of the std thread-local that RE-012-node115-tcp-stream-polls bound by name."""
    tail, found = symbol[symbol.index('4hash6random'):], set()

    def walk(value):
        if isinstance(value, dict):
            if str(value.get('object_symbol', '')).endswith(tail) and 'tls_offset' in value:
                found.add(value['tls_offset'])
            value = list(value.values())
        for one in value if isinstance(value, list) else ():
            walk(one)

    walk(json.loads(POLLS.read_text()))
    require(len(found) == 1, f'offsets of {symbol}: {found}')
    return found.pop()


def fill(row):
    """The compiled body with its fields. A thread-local load becomes a move of the offset (x86-64 psABI, IE to LE)."""
    start, out = int(row['start'], 16), bytearray.fromhex(row['body'])
    for f in row['fields']:
        at, value = f['offset'], f['to'] - int(row['start'], 16) - f['offset'] - 4
        if f['kind'] == GOTTPOFF:
            rex, op, modrm = out[at - 3:at]
            require(op == 0x8b and modrm & 0xc7 == 5, f'{start:#x}+{at}: not a thread-local load')
            out[at - 3:at] = bytes([0x48 | (rex & 4) >> 2, 0xc7, 0xc0 | modrm >> 3 & 7])
            value = f['to']
        out[at:at + 4] = struct.pack('<i', value)
    return bytes(out)


def check(target, data, derived):
    require(data['target_sha256'] == uc.SHA256 == closure.sha(target.data), 'target digest')
    require([int(r['start'], 16) for r in data['windows']] == sorted(WINDOWS), 'one record per window')
    require(data == derived, 'the records are not what the rules give')
    for row in data['windows']:
        start = int(row['start'], 16)
        require(target.fdes[start]['end'] - start == row['bytes'], f'{start:#x}: extent')
        require(fill(row) == target.body(start, row['bytes']), f'{start:#x}: differs from #115')


def compiled(job):
    """The compiled body of each window of one source, as hex."""
    name, folder, target = job
    out, home = folder / 'out', folder / 'home'
    out.mkdir(parents=True)
    home.mkdir()
    env = closure.environment(home)
    if name == 'rate-buckets':
        obj, section, offset, size = CALL.constructor(CALL.compile_spelling('chosen', out, env))
        place = CALL.compiled_location(obj, section, offset, CALL.FIELD)
        require(place == json.loads((CALL_ONCE / 'location.json').read_text()), f'compiled Location {place}')
        return [bytes(obj.body(section, offset, size)[0]).hex()]
    deps, found = closure.cargo(WAVE9 / 'harness/savep', out, dict(env, RUSTFLAGS='-Csave-temps')), set()
    size = target.fdes[TWIN]['end'] - TWIN
    for path in sorted(p for p in deps.glob('*.o') if 'no-opt' not in p.name):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF' or struct.unpack_from('<HH', data, 16) != (1, 62):
            continue
        obj = uc.Object(data)
        for _, section, offset, length in obj.functions():
            if length == size and names_message(obj, section, offset, size):
                found.add(bytes(obj.body(section, offset, size)[0]).hex())
    require(len(found) == 1, f'{len(found)} compiled closures with the message savep')
    return sorted(found)


def names_message(obj, section, offset, size):
    for at, (_, index, _) in obj.relocations(section).items():
        _, _, home, value, _ = obj.syms[index]
        if offset <= at < offset + size and 0 < home < len(obj.sh) and obj.section_name(home).startswith('.rodata') and \
                obj.section(home)[value:].startswith(MESSAGE):
            return True
    return False


def rebuild(target):
    (closure.ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=closure.ROOT / 'work') as scratch, ThreadPoolExecutor(4) as pool:
        jobs = [(n, Path(scratch) / f'{n}-{turn}', target) for turn in 'ab' for n in ('savep', 'rate-buckets')]
        first = list(pool.map(compiled, jobs))
    require(first[:2] == first[2:], 'the two builds differ')
    _, small, large = bodies()
    require(first[:2] == [[small.hex()], [large.hex()]], 'rebuilt bodies differ from the stored ones')
    print('2 sources built twice, registry-free, empty CARGO_HOME: compiled bodies identical and equal to the stored ones')


def controls(target, data, derived):
    def at(rows, start, offset):
        row = next(r for r in rows['windows'] if r['start'] == hex(start))
        return next(f for f in row['fields'] if f['offset'] == offset)

    def code(rows):
        body = bytearray.fromhex(rows['windows'][0]['body'])
        body[0] ^= 1
        rows['windows'][0]['body'] = body.hex()

    def flip(start, offset):
        return lambda rows: at(rows, start, offset).update(to=at(rows, start, offset)['to'] ^ 1)

    cases = {'code bit': code, 'unit value bit': flip(CLOSURES[0], 19), 'unit value bit, second closure': flip(CLOSURES[1], 180),
             'message bit': flip(CLOSURES[1], 51), 'location bit': flip(RATES, 528), 'thread-local bit': flip(RATES, 195),
             'read value bit': flip(RATES, 846), 'earlier value bit': flip(RATES, 549),
             'target digest': lambda rows: rows.update(target_sha256='0' + uc.SHA256[1:]),
             'extent': lambda rows: rows['windows'][0].update(bytes=197)}
    for name, damage in cases.items():
        # Once against the rules, and once with the damaged record as its own derivation, so the bytes must reject it.
        for rule in (derived, None):
            rows = copy.deepcopy(data)
            damage(rows)
            require(rows != data, f'control without effect: {name}')
            try:
                check(target, rows, rows if rule is None else rule)
            except ValueError:
                continue
            raise SystemExit(f'control accepted: {name}')
        print(f'control rejected: {name}')
    # Wrong copies: in the closures, take the copy nearest to the window instead of that of the nearest user.
    node, wrong = Node(target), 0
    for start in CLOSURES:
        field = at(data, start, 19)
        wrong += min(node.copies(field['to']), key=lambda c: abs(c - start)) != field['to']
    require(wrong == 2, 'the nearest copy of the formatter is expected to be the wrong one')
    print('control rejected: nearest copy of the formatter, both closures')


def main():
    ap = argparse.ArgumentParser()
    for option in ('--self-test', '--rebuild', '--write'):
        ap.add_argument(option, action='store_true')
    args, target = ap.parse_args(), uc.load_target()
    if args.rebuild:
        rebuild(target)
    derived = json.loads(json.dumps(derive(Node(target))))
    if args.write:
        rule = {k: v for k, v in derived.items() if k != 'windows'}
        (HERE / 'records.json').write_text(json.dumps(derived['windows'], indent=1) + '\n')
        (HERE / 'rule.json').write_text(json.dumps(rule, indent=1) + '\n')
        (HERE / 'placed.bin').write_bytes(b''.join(fill(r) for r in derived['windows']))
    data = dict(json.loads((HERE / 'rule.json').read_text()), windows=json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204))
    check(target, data, derived)
    require((HERE / 'placed.bin').read_bytes() == b''.join(fill(r) for r in data['windows']), 'placed.bin')
    for row in data['windows']:
        rules = defaultdict(int)
        for f in row['fields']:
            rules[f['rule'].split(':')[0]] += 1
        print(f"{row['start']}: {row['bytes']}/{row['bytes']} bytes equal; fields: "
              + ', '.join(f'{n} {r}' for r, n in sorted(rules.items())))
    for at, r in data['unit_rule'].items():
        print(f"unit rule for the callee at +{at}: right for {r['rule_right']} of {r['users']} other functions, {r['copies']} copies")
    if args.self_test:
        controls(target, data, derived)
    return 0


if __name__ == '__main__':
    sys.exit(main())
