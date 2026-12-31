#!/usr/bin/env python3
"""Six statics of node #115 whose pointer leads to a function: transport function, static and function out of one program.

  verify.py [--check]          judge records.json against #115 and require operands.tsv, fields.tsv and placed.bin
  verify.py --self-test        the same, then one defect per control
  verify.py --rebuild          compile the harness (cargo, offline) and require records.json
  verify.py --collect DIR      read objects of DIR/<build>/*.o; with --write store records.json and the tables
Nothing compiled here is linked or run; #115 is only read.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import elf  # noqa: E402

ROOT = Path(os.environ.get('NODE115_ROOT', HERE.parents[2]))
NODE = ROOT / 'artifacts/node/115/hl-node'
PC32, PLT32, GOTPCREL, GOTTPOFF, ABS64 = 2, 4, 9, 22, 1
KIND = {PC32: 'pc32', PLT32: 'plt32', GOTPCREL: 'gotpcrel', GOTTPOFF: 'gottpoff', 41: 'gotpcrelx', 42: 'gotpcrelx'}
GOT = (GOTPCREL, 41, 42)
CASES = json.loads((HERE / 'cases.json').read_text())
TRANSPORT = {int(k, 0): v for k, v in CASES['transport'].items()}   # address: [size, build, symbol regex, role]
STATICS = {int(k, 0): v for k, v in CASES['statics'].items()}       # address: [size, slot offset, role]
BEHIND = {int(k, 0): v for k, v in CASES['behind'].items()}         # address: [size, role]
OPERANDS = [(int(a, 0), off, int(s, 0)) for a, off, s in CASES['operands']]
sha = lambda b: hashlib.sha256(b).hexdigest()


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def stable(name):
    """A symbol without the hashes that depend on the path of the checkout."""
    name = re.sub(r'17h[0-9a-f]{16}E', '17h<hash>E', name)
    name = re.sub(r'\.llvm\.\d+', '.llvm.<id>', name)
    return re.sub(r'anon\.[0-9a-f]{32}', 'anon.<hash>', name)


def masked(refs):
    """Bytes a relocation decides. For a thread-local load the linker may also rewrite the instruction before the field."""
    out = set()
    for ref in refs:
        out.update(range(ref[0] - (3 if ref[1] == GOTTPOFF else 0), ref[0] + 4))
    return out


def outside(body, target, refs):
    """Offsets outside relocation fields at which two bodies differ, or None if the sizes differ."""
    if len(body) != len(target):
        return None
    skip = masked(refs)
    return [i for i in range(len(body)) if i not in skip and body[i] != target[i]]


class Build:
    def __init__(self, folder):
        self.objects = [elf.Object(p) for p in sorted(folder.glob('*.o'))]
        self.where = {}
        for obj in self.objects:
            for label, kind, sec, value, size in obj.symbols:
                if label and 0 < sec < 0xff00 and kind != 3:
                    self.where.setdefault(label, []).append((obj, sec, value, size))

    def resolve(self, obj, symbol):
        """Object, section, offset, size and label of a referenced symbol; None for one outside the kept objects."""
        label, kind, sec, value, size = symbol
        if 0 < sec < 0xff00:
            if kind == 3:   # a section symbol stands for the one object in its section
                size = obj.sections[sec][5]
                named = [s for s in obj.symbols if s[2] == sec and s[1] != 3 and s[0]]
                label = named[0][0] if len(named) == 1 else label
            return obj, sec, value, size or obj.sections[sec][5] - value, label
        # two programs of one build stay apart: the file name starts with the program
        program = obj.name.split('-')[0]
        hits = [h for h in self.where.get(label, []) if h[0].name.split('-')[0] == program]
        return (*hits[0], label) if hits else None

    def function(self, at):
        obj, sec, value, size, label = at
        refs = obj.refs(sec, value, size)
        return dict(symbol=stable(label), object=stable_object(obj.name), body=obj.content(sec, value, size).hex(),
                    fields=[[o, k, stable(s[0]), a, self.describe(obj, k, s, a)] for o, k, s, a in refs])

    def describe(self, obj, kind, symbol, addend):
        """What the operand reaches: size and digest of a function, bytes and pointers of a data object."""
        at = self.resolve(obj, symbol)
        if at is None:
            return None
        o, sec, value, size, label = at
        name, flags = o.sections[sec][0], o.sections[sec][2]
        body, refs = o.content(sec, value, size), o.refs(sec, value, size)
        out = dict(name=stable(label), size=size)
        if flags & 4:
            return dict(out, code=body.hex() if size <= 2000 else None, fields=[[r, k, stable(s[0]), a] for r, k, s, a in refs] if size <= 2000 else None)
        points = []
        for r, k, s, a in refs:
            to = self.resolve(o, s)
            text = code = inner = None
            if to and to[0].sections[to[1]][2] & 4:
                if to[3] <= 2000:
                    code = to[0].content(to[1], to[2], to[3]).hex()
                    inner = [[x, y, stable(z[0]), w] for x, y, z, w in to[0].refs(to[1], to[2], to[3])]
            elif to:
                text = to[0].content(to[1], to[2] + a, max(0, min(to[3] - a, 96))).hex()
            points.append([r, k, stable(to[4] if to else s[0]), a, text, code, inner])
        return dict(out, section=re.sub(r'\.[_a-zA-Z0-9$.]*$', '', name) if name.startswith('.rodata') else name.split('._ZN')[0],
                    bytes=body[:256].hex(), pointers=points)


def stable_object(name):
    """`program/crate` of an object file; hashes and the unit number depend on the path of the checkout."""
    parts = name.split('.')
    return parts[0].split('-')[0] + '/' + (parts[1].split('-')[0] if len(parts) > 3 else parts[0])


def collect(folder, node):
    """Follow each transport function to its static and on to the function behind the slot."""
    builds = {name: Build(folder / name) for name in CASES['builds']}
    out = dict(target=elf.SHA, transport={}, statics=[], behind=[])
    for address, (size, name, regex, _) in TRANSPORT.items():
        build, target, best = builds[name], node.read(address, size), None
        for obj in build.objects:
            for label, kind, sec, value, length in obj.symbols:
                if kind == 2 and length and 0 < sec < 0xff00 and re.search(regex, label) and 'drop_in_place' not in label:
                    body = obj.content(sec, value, length)
                    diff = outside(body, target, obj.refs(sec, value, length))
                    rank = (diff is None, abs(length - size) if diff is None else len(diff))
                    if best is None or rank < best[0]:
                        best = rank, (obj, sec, value, length, label)
        if best is None:
            sys.exit(f'{address:#x}: no compiled function {regex}')
        obj, sec, value, length, _ = best[1]
        program = stable_object(obj.name).split('/')[0]
        out['transport'][f'{address:#x}'] = dict(build.function(best[1]), build=name, program=program)
        refs = {o: (k, s, a) for o, k, s, a in obj.refs(sec, value, length)}
        for fn, field, static in OPERANDS:
            if fn != address or field not in refs:
                continue
            at = build.resolve(obj, refs[field][1])
            if at is None:
                continue
            if any(r['static'] == f'{static:#x}' and r['program'] == program for r in out['statics']):
                continue
            o, s, v, n, label = at
            slot = STATICS[static][1]
            pointers = [[r, k, stable(x[0]), a] for r, k, x, a in o.refs(s, v, n)]
            out['statics'].append(dict(static=f'{static:#x}', program=program, symbol=stable(label), object=stable_object(o.name),
                                       size=n, bytes=o.content(s, v, n).hex(), pointers=pointers))
            hit = [x for r, k, x, a in o.refs(s, v, n) if r == slot and k == ABS64]
            to = build.resolve(o, hit[0]) if hit else None
            if to:
                out['behind'].append(dict(build.function(to), static=f'{static:#x}', program=program))
    return out


def judge(records, node):
    """Rows of operands.tsv, and every defect found. Uses the stored compiled bodies and #115 only."""
    bad, rows = [], []
    if records['target'] != elf.SHA:
        bad.append('target digest')
    statics = {(int(s['static'], 0), s['program']): s for s in records['statics']}
    behind = {(int(b['static'], 0), b['program']): b for b in records['behind']}
    for address, field, static in OPERANDS:
        where = f'{address:#x}+{field}'
        size, build, _, _ = TRANSPORT[address]
        static_size, slot, _ = STATICS[static]
        fn = records['transport'].get(f'{address:#x}')
        key = static, fn and fn['program']
        st, to = statics.get(key), behind.get(key)
        if not fn or not st or not to:
            bad.append(f'{where}: no compiled chain')
            continue
        body = bytes.fromhex(fn['body'])
        diff = outside(body, node.read(address, size), fn['fields'])
        if diff is None or diff:
            bad.append(f'{where}: transport function differs ({len(body)} of {size} bytes, {diff and len(diff)} outside fields)')
        ref = next((f for f in fn['fields'] if f[0] == field), None)
        if ref is None or ref[2] != st['symbol'] and (not ref[4] or ref[4]['name'] != st['symbol']):
            bad.append(f'{where}: the compiled operand does not name the static')
            continue
        # S + A - P is stored in the linked file
        reach = address + field + struct.unpack('<i', node.read(address + field, 4))[0] - ref[3]
        via = ''
        if ref[1] in GOT:
            reach, via = node.pointer(reach), 'got '
        if reach != static:
            bad.append(f'{where}: #115 reaches {reach and hex(reach)}, not the static')
        data = bytes.fromhex(st['bytes'])
        holes = {i for p in st['pointers'] for i in range(p[0], p[0] + 8)}
        if len(data) != static_size or any(a != b for i, (a, b) in enumerate(zip(data, node.read(static, len(data)))) if i not in holes):
            bad.append(f'{where}: bytes of the static differ')
        if sorted(p[0] for p in st['pointers']) != [i for i in range(0, static_size, 8) if static + i in node.rela]:
            bad.append(f'{where}: the static has its pointers at other places')
        pointer = next((p for p in st['pointers'] if p[0] == slot), None)
        if pointer is None or pointer[3]:
            bad.append(f'{where}: no pointer at +{slot}')
            continue
        leads = node.pointer(static + slot)
        if leads not in BEHIND:
            bad.append(f'{where}: #115 leads to {leads and hex(leads)}')
            continue
        target_size = BEHIND[leads][0]
        code = bytes.fromhex(to['body'])
        diff = outside(code, node.read(leads, target_size), to['fields'])
        if diff is None or diff:
            bad.append(f'{where}: function behind the slot differs ({len(code)} of {target_size} bytes, {diff and len(diff)} outside fields)')
        result = 'equal outside fields' if diff == [] else 'different'
        rows.append([f'{address:#x}', field, f'{static:#x}', slot, build, fn['symbol'], fn['object'], st['symbol'], via + KIND[ref[1]],
                     f'{leads:#x}', to['symbol'], to['object'], target_size, len(to['fields']), result])
    return rows, bad


HEAD = ['function', 'field', 'static', 'slot offset', 'build', 'compiled function', 'compiled object', 'compiled static', 'operand',
        'function behind the slot in #115', 'compiled function behind the slot', 'its compiled object', 'size', 'its fields', 'compare result']


def tsv(head, rows):
    return ''.join('\t'.join(map(str, r)) + '\n' for r in [head, *rows])


FIELD_HEAD = ['function', 'field', 'operand', 'compiled symbol', 'destination in #115', 'result', 'note']


def import_name(node, address):
    """Name of an imported function reached through a stub `jmp [rip+x]` of the linker."""
    code = node.read(address, 6)
    if code[:2] != b'\xff\x25':
        return None
    return node.names.get(address + 6 + struct.unpack('<i', code[2:])[0])


def same_content(field, target, node):
    """Compare what the compiled operand reaches with what #115 has there. Returns a result and a note."""
    kind, symbol, desc = field[1], field[2], field[4]
    if desc is None:
        known = CASES['registered'].get(f'{target:#x}') if target else None
        if known and known[0] == symbol:
            return 'same name', known[1]
        return 'open', 'outside the kept objects'
    if 'code' in desc:
        if desc['code'] is None:
            return 'open', f"compiled function of {desc['size']} bytes not kept"
        body = bytes.fromhex(desc['code'])
        diff = outside(body, node.read(target, len(body)), desc['fields'])
        if diff == []:
            return 'equal code', f'{len(body)} bytes outside fields'
        return 'open', CASES['stand_ins'].get(re.sub(r'17h<hash>E.*', '', symbol), 'compiled body differs')
    size = desc['size']
    body, have = bytes.fromhex(desc['bytes']), node.read(target, min(size, 256))
    holes = {i for p in desc['pointers'] for i in range(p[0], p[0] + 8)}
    if any(a != b for i, (a, b) in enumerate(zip(body, have)) if i not in holes):
        location = size == 24 and len(desc['pointers']) == 1
        return ('open', 'panic Location with the path and line of the harness') if location else ('open', 'other bytes')
    wrong = []
    for at, _, name, _, text, code, inner in desc['pointers']:
        leads = node.pointer(target + at)
        if leads is None:
            wrong.append(f'no pointer at +{at}')
        elif code is not None:
            body = bytes.fromhex(code)
            if outside(body, node.read(leads, len(body)), inner) != []:
                wrong.append(f'+{at} leads to {leads:#x}, the compiled {name} is a stand-in')
        elif text is None or node.read(leads, len(text) // 2).hex() != text:
            wrong.append(f'+{at} leads to other content')
    if wrong:
        return 'open', f"{size} bytes equal; " + '; '.join(wrong)
    return 'equal data', f"{size} bytes, {len(desc['pointers'])} pointers"


def fields_of(records, node):
    """One row per field of the three functions that were equal outside fields only."""
    rows = []
    for fn in ('0x47833c0', '0x4780990', '0x15689d0'):
        address = int(fn, 0)
        rec = next((b for b in records['behind'] if node.pointer(int(b['static'], 0) + STATICS[int(b['static'], 0)][1]) == address), None)
        if rec is None or outside(bytes.fromhex(rec['body']), node.read(address, BEHIND[address][0]), rec['fields']) != []:
            continue
        seen = {}
        for f in rec['fields']:
            offset, kind, symbol, addend, _ = f
            target = address + offset + struct.unpack('<i', node.read(address + offset, 4))[0] - addend
            name = None
            if kind in GOT:
                name = node.names.get(target)
                target = None if name else node.pointer(target)
            else:
                name = import_name(node, target)
            if name is not None:
                result, note = ('same name', 'import') if name == symbol else ('open', f'import {name}')
                where = f'import {name}'
            else:
                result, note = same_content(f, target, node)
                where = f'{target:#x}'
            if seen.setdefault((symbol, addend), where) != where:
                result, note = 'open', 'one symbol, two destinations'
            rows.append([fn, offset, KIND[kind], symbol, where, result, note])
    return rows


def load():
    return json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204)


def check(records, node, tables=True):
    rows, bad = judge(records, node)
    fields = fields_of(records, node)
    if tables:
        for name, head, table in (('operands.tsv', HEAD, rows), ('fields.tsv', FIELD_HEAD, fields)):
            if (HERE / name).read_text() != tsv(head, table):
                bad.append(f'{name} is not what the records give')
    return rows, fields, bad


def flip(records, group, index, at):
    row = records[group][index]
    body = bytearray.fromhex(row['body'])
    skip = masked(row['fields'])
    at = next(i for i in range(at, len(body)) if i not in skip)
    body[at] ^= 1
    row['body'] = body.hex()


def controls(records, node):
    """Each defect must be reported. Returns the names of those that are not."""
    fn = next(iter(records['transport']))
    operand = next(o for o in OPERANDS if f'{o[0]:#x}' == fn)

    def body(r): flip(r, 'transport', fn, 40)
    def behind(r): flip(r, 'behind', 0, 20)
    def shorter(r): r['transport'][fn]['body'] = r['transport'][fn]['body'][:-2]
    def slot(r):
        s = next(s for s in r['statics'] if s['static'] == '0x64965c8')
        next(p for p in s['pointers'] if p[0] == 32)[0] = 24
    def lost(r): r['behind'].pop(0)
    def swapped(r):
        a, b = r['behind'][1], r['behind'][2]
        a['static'], b['static'] = b['static'], a['static']
    def static_bytes(r): r['statics'][0]['bytes'] = 'ff' + r['statics'][0]['bytes'][2:] if r['statics'][0]['pointers'][0][0] else r['statics'][0]['bytes'][:-2] + 'ff'
    def other_static(r):
        f = next(f for f in r['transport'][fn]['fields'] if f[0] == operand[1])
        f[2] = 'elsewhere'
        f[4] = None
    def addend(r): next(f for f in r['transport'][fn]['fields'] if f[0] == operand[1])[3] += 8
    def digest(r): r['target'] = '0' * 64
    missed = []
    for change in (body, behind, shorter, slot, lost, swapped, static_bytes, other_static, addend, digest):
        broken = copy.deepcopy(records)
        change(broken)
        found = judge(broken, node)[1]
        print(f"control {'rejected' if found else 'MISSED'}: {change.__name__}: {found[0] if found else ''}")
        if not found:
            missed.append(change.__name__)
    return missed


def rebuild(out):
    """Two programs, compiled offline with an empty CARGO_HOME; the linker stand-in only keeps the object files."""
    env = dict(os.environ, CARGO_HOME=str(out / 'home'), CARGO_INCREMENTAL='0', PYTHONDONTWRITEBYTECODE='1',
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(HERE / 'harness/link.sh'))
    target = Path(env.setdefault('CARGO_TARGET_DIR', str(out / 'target')))
    kept = re.compile(CASES['keep'])
    for name in CASES['builds']:
        run = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', 'x86_64-unknown-linux-gnu',
                              '--manifest-path', str(HERE / 'harness' / name / 'Cargo.toml')], env=env, capture_output=True, text=True)
        if run.returncode:
            sys.exit(run.stderr[-3000:])
        (out / name).mkdir()
        for obj in target.glob(f"x86_64-unknown-linux-gnu/release/deps/{CASES['builds'][name]}*.objs/*.o"):
            if kept.search(obj.name):
                shutil.copy(obj, out / name / obj.name)
        print(f"{name}: compiled, {len(list((out / name).glob('*.o')))} objects read")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--collect', type=Path)
    parser.add_argument('--write', action='store_true')
    opts = parser.parse_args()
    node = elf.Node(NODE)
    if opts.rebuild or opts.collect:
        with tempfile.TemporaryDirectory() as tmp:
            records = json.loads(json.dumps(collect(opts.collect or rebuild(Path(tmp)), node)))
        if opts.write:
            (HERE / 'records.json').write_text(json.dumps(records, indent=0, separators=(',', ':')) + '\n')
            (HERE / 'operands.tsv').write_text(tsv(HEAD, judge(records, node)[0]))
            (HERE / 'fields.tsv').write_text(tsv(FIELD_HEAD, fields_of(records, node)))
        elif opts.rebuild:
            same = records == load()
            print('rebuild: records', 'equal' if same else 'DIFFER')
            if not same:
                sys.exit(1)
    records = load()
    rows, fields, bad = check(records, node)
    for r in rows:
        print(f'{r[0]}+{r[1]} -> {r[2]} +{r[3]} -> {r[9]}: {r[12]} bytes, {r[14]}')
    total = {}
    for f in fields:
        total.setdefault(f[0], []).append(f[5] != 'open')
    for fn, done in total.items():
        print(f'{fn}: {sum(done)} of {len(done)} fields lead to the same content as in #115')
    for b in bad:
        print('DEFECT', b)
    if opts.self_test and (missed := controls(records, node)):
        bad.append(f'controls missed: {missed}')
    if bad:
        sys.exit(1)
    print(f'ok: {len(rows)} operands, {len({r[2] for r in rows})} statics')


if __name__ == '__main__':
    main()
