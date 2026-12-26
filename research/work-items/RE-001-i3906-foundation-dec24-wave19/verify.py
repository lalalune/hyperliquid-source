#!/usr/bin/env python3
"""Check rebuilt functions against complete node #115 FDEs. Static only: neither the node nor a probe is run.

  verify.py                 recheck bodies.bin and records.json against the target
  verify.py --self-test     the same, plus the negative controls
  verify.py --rebuild       also compile the harness twice (separate directories, empty CARGO_HOME) and compare
  verify.py --write         rebuild and write bodies.bin and records.json
  verify.py --register      write proposed-window.json; the range is held by a row in another shard
"""
import argparse
import bisect
import collections
from concurrent.futures import ThreadPoolExecutor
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
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

PLAN = json.loads((HERE / 'plan.json').read_text())
GOT_KINDS, CALL_KINDS = (9, 41, 42), (2, 4)
TLS_KIND = 22  # R_X86_64_GOTTPOFF: the linker rewrites the load to an immediate, checked byte for byte by byte_progress.compare


class Failed(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Failed(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def plain(symbol):
    """A symbol without its crate-dependent hash and ThinLTO suffix."""
    return re.sub(r'17h[0-9a-f]{16}E', '', re.sub(r'\.llvm\.\d+', '', symbol))


def source_file(path):
    """A vendored source file without the directory and version that differ between checkouts."""
    return re.sub(r'^.*/(?:z_)?vendor/([a-z0-9_-]+?)(?:-\d+\.\d+\.\d+)?/src/', r'\1/src/', path)


class Target:
    def __init__(self, data):
        need(sha(data) == PLAN['target_sha256'], 'target digest')
        self.data = data
        at, count = struct.unpack_from('<Q', data, 32)[0], struct.unpack_from('<H', data, 56)[0]
        heads = [struct.unpack_from('<IIQQQQQQ', data, at + 56 * i) for i in range(count)]
        self.loads = [(h[3], h[2], h[5]) for h in heads if h[0] == 1]
        self.tls = next((h[6], h[7]) for h in heads if h[0] == 7)
        self.writable = [(h[3], h[3] + h[6]) for h in heads if h[0] == 1 and h[1] & 2]
        at, count = struct.unpack_from('<Q', data, 40)[0], struct.unpack_from('<H', data, 60)[0]
        sect = [struct.unpack_from('<IIQQQQIIQQ', data, at + 64 * i) for i in range(count)]
        self.relative, self.imports = {}, {}
        for s in sect:
            if s[1] != 4:
                continue
            symbols, strings = sect[s[6]], sect[sect[s[6]][6]]
            for slot, info, addend in struct.iter_unpack('<QQq', data[s[4]:s[4] + s[5]]):
                if info & 0xffffffff == 8:
                    self.relative[slot] = addend
                elif info >> 32:
                    name = strings[4] + struct.unpack_from('<I', data, symbols[4] + 24 * (info >> 32))[0]
                    self.imports[slot] = data[name:data.index(b'\0', name)].decode()
        self.fdes = {row['start']: row['end'] for row in fde_extents(data)[1]}

    def read(self, va, size):
        for start, offset, length in self.loads:
            if start <= va and va + size <= start + length:
                return self.data[offset + va - start:offset + va - start + size]
        raise Failed('unmapped %#x' % va)

    def body(self, start):
        need(start in self.fdes, '%#x is not an FDE start' % start)
        return self.read(start, self.fdes[start] - start)


def constant(heads, content, rows, section, offset):
    """A short read-only constant, named by its bytes, or a panic location, named by path, line and column.

    Anything else stays unnamed and bind() rejects it."""
    if not 0 < section < len(heads) or heads[section][1] != 1 or heads[section][2] & 4:
        return ''
    fields = rows.get(section, [])
    if len(fields) == 1 and heads[section][5] == 24 and offset == 0 and fields[0][0] == 0:
        text, size, line, column = fields[0][2], *struct.unpack_from('<QII', content(heads[section]), 8)
        at = (text[3] if text[1] != 3 else 0) + fields[0][3]
        path = content(heads[text[2]])[at:at + size].decode()
        if not path.endswith('.rs'):  # a constant std::io::Error message with its kind
            return 'message:%d:%s' % (line & 255, path)
        return 'location:%s:%d:%d' % (source_file(path), line, column)
    if fields or heads[section][2] & 1:
        return ''
    data = content(heads[section])[offset:]
    if heads[section][2] & 0x30 == 0x10:  # mergeable entries of one size, such as floating-point constants
        data = data[:heads[section][9]]
    if heads[section][2] & 0x30 == 0x30:  # mergeable zero-terminated strings, such as format templates
        data = data[:data.index(b'\0') + 1]
    return 'const:' + data.hex() if 0 < len(data) <= 64 else ''


def jump_table(heads, rows, section, offset, owner):
    """A table of 32-bit code offsets, named by the function offsets its entries lead to."""
    fields = sorted(rows.get(section, []), key=lambda f: f[0])
    if offset or not 0 < section < len(heads) or 4 * len(fields) != heads[section][5] or not fields:
        return ''
    where = [(at, symbol[2], symbol[3] + addend - at) for at, kind, symbol, addend in fields if kind == 2]
    if len(where) != len(fields) or len({w[1] for w in where}) != 1 or (where[0][1], 0) not in owner:
        return ''
    return 'table:' + ','.join('%d' % w[2] for w in where)


def vtable(heads, content, rows, section, offset, owner):
    """A vtable, or a record of one function pointer: its plain words, and '&' plus the function name for each pointer."""
    if offset or not 0 < section < len(heads) or not rows.get(section) or heads[section][5] % 8 or heads[section][5] in (16, 24):
        return ''
    words = [str(w) for w, in struct.iter_unpack('<Q', content(heads[section]))]
    for at, kind, symbol, addend in rows[section]:
        name = owner.get((symbol[2], symbol[3] + addend)) or (symbol[0] if not symbol[2] and not addend else '')
        if kind != 1 or not name or at % 8:
            return ''
        words[at // 8] = '&' + name
    return 'vtable:' + ' '.join(words)


def sysroot(cache={}):
    """Bodies of the prebuilt standard library, from the archives of the pinned toolchain."""
    if not cache:
        root = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], check=True, capture_output=True, text=True).stdout.strip()
        for path in sorted(Path(root).glob('lib/rustlib/x86_64-unknown-linux-gnu/lib/lib*.rlib')):
            data, at = path.read_bytes(), 8
            while path.name.split('-')[0] in ('libstd', 'libcore', 'liballoc') and at < len(data):
                size = int(data[at + 48:at + 58])
                for name, value in functions(data[at + 60:at + 60 + size]).items():
                    cache.setdefault(name, []).append(value)
                at += 60 + size + size % 2
    return cache


def functions(data, shared=None):
    """Every function of a compiler object: name -> (body, relocations with their defining symbol).

    `shared` collects constants that ThinLTO gave a global name because another object uses them."""
    if data[:4] != b'\x7fELF':
        return {}
    at, count = struct.unpack_from('<Q', data, 40)[0], struct.unpack_from('<H', data, 60)[0]
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, at + 64 * i) for i in range(count)]
    content = lambda h: data[h[4]:h[4] + h[5]]  # noqa: E731
    table = next((h for h in heads if h[1] == 2), None)
    if table is None:
        return {}
    strings, symbols = content(heads[table[6]]), []
    for name, info, _, section, value, size in struct.iter_unpack('<IBBHQQ', content(table)):
        symbols.append((strings[name:strings.index(b'\0', name)].decode(), info & 15, section, value, size))
    owner = {(s[2], s[3]): s[0] for s in symbols if s[1] == 2 and s[4]}

    def variable(section, offset):
        """A place inside a static variable of this object, named by the variable and the offset."""
        for name, kind, where, value, size in symbols:
            if kind == 1 and where == section and value <= offset < value + size and 0 < where < count and heads[where][2] & 1:
                return 'static:%s+%d' % (name, offset - value)
        return ''
    rows = collections.defaultdict(list)
    for h in heads:
        if h[1] == 4:
            for offset, info, addend in struct.iter_unpack('<QQq', content(h)):
                rows[h[7]].append((offset, info & 0xffffffff, symbols[info >> 32], addend))
    out = {}
    for name, kind, section, value, size in symbols:
        if kind == 1 and name.startswith('anon.') and 0 < section < count and shared is not None:
            shared[name] = constant(heads, content, rows, section, value) or vtable(heads, content, rows, section, value, owner)
        if kind != 2 or not size or not 0 < section < count:
            continue
        fields = []
        for offset, rkind, symbol, addend in sorted(rows[section], key=lambda r: r[0]):
            if value <= offset < value + size:
                label = symbol[0]
                if symbol[1] == 3:  # section symbol plus offset
                    at_offset = symbol[3] + addend + 4
                    label = (owner.get((symbol[2], at_offset), '') or constant(heads, content, rows, symbol[2], at_offset)
                             or jump_table(heads, rows, symbol[2], at_offset, owner)
                             or vtable(heads, content, rows, symbol[2], at_offset, owner) or variable(symbol[2], at_offset))
                elif rkind == 2 and not symbol[2] and symbol[0].startswith('anon.') and addend != -4:
                    label = '%s+%d' % (symbol[0], addend + 4)  # inside a constant of another object
                elif rkind == 2 and not symbol[2] and plain(symbol[0]) in PLAN['data']:  # a static variable of another object
                    label = 'static:%s+%d' % (symbol[0], addend + 4)
                elif rkind not in GOT_KINDS and (symbol[1] == 1 or symbol[1] == 0 and symbol[2]):
                    label = (constant(heads, content, rows, symbol[2], symbol[3] + addend + 4)
                             or jump_table(heads, rows, symbol[2], symbol[3] + addend + 4, owner)
                             or vtable(heads, content, rows, symbol[2], symbol[3] + addend + 4, owner)
                             or variable(symbol[2], symbol[3] + addend + 4))
                past = 0
                if not label and rkind not in GOT_KINDS and symbol[1] in (1, 3):  # one immediate byte follows the operand
                    label = variable(symbol[2], symbol[3] + addend + 5)
                    past = int(bool(label))
                fields.append({'offset': offset - value, 'width': 4, 'kind': rkind, 'addend': -4 - past, 'symbol': label})
                if rkind == TLS_KIND:
                    fields[-1]['relaxation'] = 'gottpoff-ie-le'
        out[name] = (content(heads[section])[value:value + size], fields)
    return out


def compile_harness(folder):
    """Offline Cargo build of an edited copy of the state-type drop harness, with an empty CARGO_HOME. Linking is replaced by /bin/true."""
    source, place = ROOT / PLAN['harness'], folder / 'x/y/z/harness'
    place.parent.mkdir(parents=True)
    (folder / 'src').symlink_to(ROOT / 'src')  # the vendored crates, at the depth the harness expects
    shutil.copytree(source, place)
    need('registry+' not in (place / 'Cargo.lock').read_text(), 'registry dependency')
    for edit in PLAN['edits']:
        path = place / edit['file']
        text = path.read_text()
        need(text.count(edit['old']) == edit['count'], 'harness edit: ' + edit['why'])
        path.write_text(text.replace(edit['old'], edit['new']))
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CARGO', 'RUSTFLAGS'))}
    vendor = ROOT / 'src/node115-risk-spot-hold-reserve/vendor'
    env.update(CARGO_HOME=str(folder / 'empty-cargo-home'), CARGO_INCREMENTAL='0',
               RUSTFLAGS='-Csave-temps --remap-path-prefix=%s=/vendor' % vendor)
    (folder / 'empty-cargo-home').mkdir()
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-q', '--release', '--offline', '--locked', '-j4', '-p', 'state_drop_bin',
                    '--target-dir', str(folder / 'target'), '--', '-Clinker=true'], cwd=place,
                   env=env, check=True, stderr=subprocess.DEVNULL)
    found, shared = collections.defaultdict(list), {}
    for path in sorted((folder / 'target').glob('release/deps/state_drop_bin-*.rcgu.o')):
        if '.no-opt.' not in path.name:
            for name, value in functions(path.read_bytes(), shared).items():
                if value not in found[name]:
                    found[name].append(value)
    need(found, 'no objects')
    for versions in found.values():
        for row in (row for _, fields in versions for row in fields):
            name, _, offset = row['symbol'].partition('+')
            whole = shared.get(name) or ''
            if offset and name.startswith('anon.') and whole.startswith('const:') and 2 * int(offset) < len(whole) - 6:
                row['symbol'] = 'const:' + whole[6 + 2 * int(offset):]
            elif not offset:
                row['symbol'] = whole or row['symbol']
    return found


def fits(target, start, candidate, found, why):
    """The number of unproven operands, or None when the candidate cannot be this function."""
    body, fields = candidate
    native = target.body(start)
    if len(body) != len(native) or masked(body, fields) != masked(native, fields):
        return None
    try:
        return sum('NOT PROVEN' in bind(target, start, dict(row), found)['check'] for row in fields)
    except Failed as error:
        why.append(str(error))
        return None


def rebuild(target):
    """Compile the harness twice and return records and bodies."""
    with tempfile.TemporaryDirectory() as tmp:
        with ThreadPoolExecutor(2) as pool:
            built = list(pool.map(compile_harness, (Path(tmp) / 'a', Path(tmp) / 'b')))
    bodies, records = b'', []
    for case in PLAN['cases']:
        pair = []
        for found in built:
            # Instances of one generic function share the readable part of their name, so choose by size and operands.
            start = int(case['starts'][0], 16)
            why = []
            hits = [(fits(target, start, v, found, why), n, *v) for n in found if re.search(case['symbol'], n) for v in found[n]]
            hits = [h for h in hits if h[0] is not None]
            hits = [h[1:] for h in hits if h[0] == min(x[0] for x in hits)]
            # Two units may each hold a copy; copies equal in code and in the readable part of every operand are one.
            hits = list({(plain(n), b, tuple(plain(r['symbol']) for r in f)): (n, b, f) for n, b, f in hits}.values())
            need(len(hits) == 1, '%s: %d candidates %s' % (case['name'], len(hits), why))
            pair.append(hits[0])
        need([(plain(n), b, [plain(r['symbol']) for r in f]) for n, b, f in pair[:1]]
             == [(plain(n), b, [plain(r['symbol']) for r in f]) for n, b, f in pair[1:]],
             case['name'] + ': the two builds differ')
        name, body, fields = pair[0]
        for start in case['starts']:
            native = target.body(int(start, 16))
            need(len(native) == len(body), '%s: %d against %d bytes' % (start, len(body), len(native)))
            rows = [bind(target, int(start, 16), dict(row), built[0]) for row in fields]
            result = compare(body, native, rows)
            need(result['relocation_qualified'], '%s: code differs at %s' % (start, result['non_relocation_difference_offsets']))
            records.append({'case': case['name'], 'start': int(start, 16), 'end': int(start, 16) + len(body),
                            'symbol': plain(name), 'source_offset': len(bodies), 'source_body_sha256': sha(body),
                            'target_body_sha256': sha(native), 'raw_equal_bytes': result['raw_equal_bytes'],
                            'relocation_bytes': result['relocation_bytes'],
                            'relocations': [dict(row, symbol=plain(row['symbol'])) for row in rows]})
        bodies += body
    return bodies, records


def destination(target, start, row):
    """Decode where the node's operand goes. Every direct call must reach an FDE start or an import stub."""
    at = start + row['offset']
    if row['kind'] == TLS_KIND:
        name = next((n for n in PLAN['thread_local'] if n in row['symbol']), None)
        value, (size, align) = struct.unpack('<i', target.read(at, 4))[0], target.tls
        need(name and value == PLAN['thread_local'][name] and -(size + align - 1 & -align) <= value < 0, 'thread-local offset %d' % value)
        return value, None
    va = at - row['addend'] + struct.unpack('<i', target.read(at, 4))[0]
    if row['symbol'].startswith('location:'):
        need(row['kind'] == 2 and va in target.relative, 'no panic location at %#x' % va)
        size, line, column = struct.unpack('<QII', target.read(va + 8, 16))
        path = target.read(target.relative[va], size).decode()
        need(row['symbol'] == 'location:%s:%d:%d' % (source_file(path), line, column), 'panic location %s:%d:%d for %s' % (path, line, column, row['symbol']))
        return va, None
    if row['symbol'].startswith('static:'):
        name, offset = plain(row['symbol'])[7:].rsplit('+', 1)
        need(row['kind'] == 2 and name in PLAN['data'] and va == int(PLAN['data'][name], 16) + int(offset)
             and any(a <= va < b for a, b in target.writable), 'static variable %s at %#x' % (row['symbol'], va))
        return va, None
    if row['symbol'].startswith('message:'):
        need(row['kind'] == 2 and va in target.relative, 'no message at %#x' % va)
        size, kind = struct.unpack('<QB', target.read(va + 8, 9))
        text = target.read(target.relative[va], size).decode()
        need(row['symbol'] == 'message:%d:%s' % (kind, text), 'message at %#x' % va)
        return va, None
    if row['symbol'].startswith('vtable:'):
        for i, word in enumerate(row['symbol'][7:].split(' ')):
            at = va + 8 * i
            same = target.relative.get(at) in target.fdes if word[0] == '&' else (
                at not in target.relative and target.read(at, 8) == struct.pack('<Q', int(word)))
            need(row['kind'] == 2 and same, 'vtable word %d at %#x' % (i, va))
        return va, None
    if row['symbol'].startswith('table:'):
        cases = [int(x) for x in row['symbol'][6:].split(',')]
        entries = struct.unpack('<%di' % len(cases), target.read(va, 4 * len(cases)))
        need(row['kind'] == 2 and [va + e - start for e in entries] == cases, 'jump table at %#x' % va)
        return va, None
    if row['symbol'].startswith('const:'):
        value = bytes.fromhex(row['symbol'][6:])
        need(row['kind'] == 2 and target.read(va, len(value)) == value, 'constant at %#x' % va)
        return va, None
    if row['kind'] in GOT_KINDS:
        if va in target.imports:
            return None, target.imports[va]
        need(va in target.relative, 'no GOT slot at %#x' % va)
        va = target.relative[va]
    need(row['kind'] in GOT_KINDS + CALL_KINDS, 'field kind')
    if plain(row['symbol']) in PLAN['data'] and row['kind'] in GOT_KINDS:  # a static variable, reached through the GOT
        need(hex(va) == PLAN['data'][plain(row['symbol'])] and any(a <= va < b for a, b in target.writable), 'static variable at %#x' % va)
        return va, None
    if va not in target.fdes:
        stub = target.read(va, 6)
        need(stub[:2] == b'\xff\x25', '%#x is neither an FDE start nor an import stub' % va)
        slot = va + 6 + struct.unpack_from('<i', stub, 2)[0]
        need(slot in target.imports, 'stub %#x' % va)
        return None, target.imports[slot]
    return va, None


def masked(body, rows):
    out = bytearray(body)
    for row in rows:
        size = 7 if 'relaxation' in row else 4
        out[row['offset'] + 4 - size:row['offset'] + 4] = bytes(size)
    return bytes(out)


def bind(target, start, row, found):
    """Check the node's destination against what the compiler's symbol denotes."""
    va, imported = destination(target, start, row)
    if imported:
        need(imported == row['symbol'], 'import %s for %s' % (imported, row['symbol']))
        return dict(row, target=imported, check='same import')
    row['target'] = hex(va)
    if row['kind'] == TLS_KIND:
        return dict(row, check='the thread-local variable named in plan.json, inside the TLS segment')
    if row['symbol'].startswith('location:'):
        return dict(row, check='the node has the same panic location there')
    if row['symbol'].startswith('const:'):
        return dict(row, check='the node has the same constant %r there' % bytes.fromhex(row['symbol'][6:]))
    if row['symbol'].startswith('static:'):
        return dict(row, check='the static variable named in plan.json, at the same offset')
    if row['symbol'].startswith('message:'):
        return dict(row, check='the node has the same error message and kind there')
    if row['symbol'].startswith('vtable:'):
        equal = []
        for i, word in enumerate(row['symbol'][7:].split(' ')):
            if word[0] == '&':
                native = target.body(target.relative[va + 8 * i])
                equal.append(any(len(b) == len(native) and masked(b, f) == masked(native, f) for b, f in found.get(word[1:], [])))
        return dict(row, check='%sthe node has the same vtable words there, and %d of %d functions are equal outside their operands'
                    % ('' if all(equal) else 'NOT PROVEN: ', sum(equal), len(equal)))
    if row['symbol'].startswith('table:'):
        return dict(row, check='the node has a jump table with the same %d cases there' % (row['symbol'].count(',') + 1))
    if row['symbol'].startswith('_rjem_') or row['symbol'] == 'ceil':  # prebuilt libraries
        window = next(w for w in registry() if w['start'] == va)
        need(window['label'].endswith(row['symbol']) or row['symbol'].startswith('_rjem_') and row['symbol'] in window['label'],
             'library function ' + window['label'])
        return dict(row, check='registered body ' + window['id'])
    if plain(row['symbol']) in PLAN['data']:
        return dict(row, check='the static variable named in plan.json')
    native = target.body(va)
    if row['symbol'] == '_Unwind_Resume':  # the unwinder comes from the system library here, linked in statically there
        return dict(row, check='NOT PROVEN: unwinder entry, destination %d bytes' % len(native))
    known = found.get(row['symbol']) or sysroot().get(row['symbol'])
    need(known, 'no compiled body for ' + row['symbol'])
    if any(len(b) == len(native) and masked(b, f) == masked(native, f) for b, f in known):
        return dict(row, check='compiled callee equals the %d-byte destination outside its operands' % len(native))
    window = next((w for w in registry() if w['start'] == va), None)
    sizes = [len(b) for b, _ in known]
    return dict(row, check='NOT PROVEN: compiled callee has %s bytes, destination %d (%s)'
                % (sizes, len(native), window['label'][:90] if window else 'unregistered'))


def registry(cache=[]):
    if not cache:
        cache.append(json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows'])
    return cache[0]


def check(target, bodies, document):
    need(document['target_sha256'] == PLAN['target_sha256'], 'record digest')
    need([(r['case'], hex(r['start'])) for r in document['records']]
         == [(c['name'], s) for c in PLAN['cases'] for s in c['starts']], 'record list')
    for r in document['records']:
        size = r['end'] - r['start']
        body, native = bodies[r['source_offset']:r['source_offset'] + size], target.body(r['start'])
        need(target.fdes[r['start']] == r['end'] and len(body) == size, '%#x extent' % r['start'])
        need(sha(body) == r['source_body_sha256'] and sha(native) == r['target_body_sha256'], '%#x digest' % r['start'])
        for row in r['relocations']:
            va, imported = destination(target, r['start'], row)
            need((imported or hex(va)) == row['target'], '%#x+%d destination' % (r['start'], row['offset']))
        result = compare(body, native, r['relocations'])
        need(result['relocation_qualified'] and result['raw_equal_bytes'] == r['raw_equal_bytes'], '%#x comparison' % r['start'])


def controls(target, bodies, document):
    """Each corrupted input must be rejected."""
    count = collections.Counter()

    def rejected(kind, action):
        try:
            action()
        except (Failed, ValueError):
            count[kind] += 1
            return
        raise Failed('control accepted: ' + kind)

    def edited(**change):
        copy = json.loads(json.dumps(document))
        copy['records'][0].update(change)
        return copy
    for r in document['records']:
        native = target.body(r['start'])
        body = bodies[r['source_offset']:r['source_offset'] + len(native)]
        fields = {i for row in r['relocations'] for i in range(row['offset'], row['offset'] + 4)}
        for i in set(range(len(body))) - fields:
            bad = bytearray(body)
            bad[i] ^= 1 << i % 8
            rejected('one-bit code changes', lambda: need(compare(bytes(bad), native, r['relocations'])['relocation_qualified'], ''))
        for j, row in enumerate(r['relocations']):
            at = slice(row['offset'], row['offset'] + 4)
            if body[at] != native[at]:
                rest = r['relocations'][:j] + r['relocations'][j + 1:]
                rejected('omitted fields', lambda: need(compare(body, native, rest)['relocation_qualified'], ''))
            if row['kind'] in CALL_KINDS:
                rejected('calls moved one byte off an FDE start', lambda: destination(target, r['start'] + 1, dict(row, offset=row['offset'] - 1, kind=4)) and need(False, ''))
        rejected('truncated bodies', lambda: compare(body[:-1], native, r['relocations']))
        rejected('starts inside an FDE', lambda: target.body(r['start'] + 1))
    first = document['records'][0]
    rejected('moved extent', lambda: check(target, bodies, edited(end=first['end'] + 1)))
    rejected('changed source digest', lambda: check(target, bodies, edited(source_body_sha256='0' * 64)))
    rejected('changed target digest', lambda: check(target, bodies, edited(target_body_sha256='0' * 64)))
    rejected('changed bodies file', lambda: check(target, bytes([bodies[0] ^ 1]) + bodies[1:], document))
    rejected('changed node', lambda: Target(target.data[:-1] + bytes([target.data[-1] ^ 1])))
    return count


def register(bodies, document):
    cases = {c['name']: c for c in PLAN['cases']}
    windows = []
    for i, r in enumerate(document['records']):
        case = cases[r['case']]
        windows.append({
            'id': '%s%x' % (PLAN['window_prefix'], r['start']), 'component': case['component'], 'target': 'node115',
            **({'dependency': case['dependency']} if case['dependency'] else {}),
            'label': '%s (%#x)' % (case['label'], r['start']), 'start': r['start'], 'end': r['end'],
            'target_body_sha256': r['target_body_sha256'],
            'source': {'path': REL + '/bodies.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                       'length': r['end'] - r['start'], 'body_sha256': r['source_body_sha256']},
            'source_kind': 'Rust 1.95.0 ThinLTO rebuild' if case['dependency'] else 'first-party clean-room rebuild',
            'boundary_basis': 'Complete #115 FDE equal to one compiler function outside its checked operands',
            'evidence': REL + '/records.json',
            'relocations': {'path': REL + '/records.json', 'pointer': ['records', i, 'relocations']}})
    (HERE / 'proposed-window.json').write_text(json.dumps({'replaces': PLAN['held_by'], 'window': windows[0]}, indent=1) + '\n')


EXPECTED_RECORDS_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'compiler': 'rustc 1.95.0 (59807616e 2026-04-14)', 'records': [{'case': 'bridge2', 'start': 64000912, 'end': 64001882, 'symbol': '_ZN4core3ptr54drop_in_place$LT$alt_state_decode..bridge..Bridge2$GT$', 'source_offset': 0, 'source_body_sha256': '0ce18976eeb2e9fedb0ab984cadb72f1854c9c62e2a658ae8ffb154cb1951ecf', 'target_body_sha256': '0d8331f8f24f1289c220f5af8a9fce5ba2455b313b7a3c428052e79a357d057c', 'raw_equal_bytes': 859, 'relocation_bytes': 116, 'relocations': [{'offset': 31, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 184, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN99_$LT$alloc..collections..btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop', 'target': '0x393d320', 'check': 'compiled callee equals the 339-byte destination outside its operands'}, {'offset': 219, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr215drop_in_place$LT$$u5b$$LP$alt_state_decode..bridge..EthEventId$C$alt_state_decode..UniqueKeyState$LT$alt_state_decode..UserUsd$C$alt_state_decode..Validator$C$alt_state_decode..CValidator$C$$LP$$RP$$GT$$RP$$u5d$$GT$', 'target': '0x4531f20', 'check': 'compiled callee equals the 311-byte destination outside its operands'}, {'offset': 230, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr215drop_in_place$LT$$u5b$$LP$alt_state_decode..bridge..EthEventId$C$alt_state_decode..UniqueKeyState$LT$alt_state_decode..UserUsd$C$alt_state_decode..Validator$C$alt_state_decode..CValidator$C$$LP$$RP$$GT$$RP$$u5d$$GT$', 'target': '0x4531f20', 'check': 'compiled callee equals the 311-byte destination outside its operands'}, {'offset': 262, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 379, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 423, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next', 'target': '0x390f750', 'check': 'compiled callee equals the 938-byte destination outside its operands'}, {'offset': 460, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 484, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop', 'target': '0x3932310', 'check': 'compiled callee equals the 849-byte destination outside its operands'}, {'offset': 510, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 522, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr246drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$alt_state_decode..UserNonce$C$alt_state_decode..Hash32$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$alt_state_decode..Signature$GT$$GT$', 'target': '0x3cff560', 'check': 'compiled callee equals the 321-byte destination outside its operands'}, {'offset': 534, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr227drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$alt_state_decode..UserNonce$C$alt_state_decode..Hash32$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$$LP$$RP$$GT$$GT$', 'target': '0x3cfc440', 'check': 'NOT PROVEN: compiled callee has [216] bytes, destination 321 (core::ptr::drop_in_place<VoteTrackerInner<ColdHardQuorumPolicy,UserNonce,Hash32,Validator,)'}, {'offset': 645, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 695, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next', 'target': '0x390b960', 'check': 'compiled callee equals the 938-byte destination outside its operands'}, {'offset': 715, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr206drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$u64$C$$LP$$RP$$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$alt_state_decode..Signature$GT$$GT$', 'target': '0x3cfc770', 'check': 'compiled callee equals the 333-byte destination outside its operands'}, {'offset': 741, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr187drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$u64$C$$LP$$RP$$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$$LP$$RP$$GT$$GT$', 'target': '0x3cfa790', 'check': 'NOT PROVEN: compiled callee has [224] bytes, destination 333 (core::ptr::drop_in_place<VoteTrackerInner<ColdHardQuorumPolicy,u64,(),Validator,NoVoter,())'}, {'offset': 768, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr215drop_in_place$LT$$u5b$$LP$alt_state_decode..bridge..EthEventId$C$alt_state_decode..UniqueKeyState$LT$alt_state_decode..UserUsd$C$alt_state_decode..Validator$C$alt_state_decode..CValidator$C$$LP$$RP$$GT$$RP$$u5d$$GT$', 'target': '0x4531f20', 'check': 'compiled callee equals the 311-byte destination outside its operands'}, {'offset': 800, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 808, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup', 'target': '0x1680cab', 'check': 'compiled callee equals the 20-byte destination outside its operands'}, {'offset': 823, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr132drop_in_place$LT$alt_state_decode..L1Map$LT$alt_state_decode..bridge..EthEventId$C$alt_state_decode..bridge..FinishedDeposit$GT$$GT$', 'target': '0x3cef250', 'check': 'compiled callee equals the 155-byte destination outside its operands'}, {'offset': 855, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr206drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$u64$C$$LP$$RP$$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$alt_state_decode..Signature$GT$$GT$', 'target': '0x3cfc770', 'check': 'compiled callee equals the 333-byte destination outside its operands'}, {'offset': 870, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr187drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$u64$C$$LP$$RP$$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$$LP$$RP$$GT$$GT$', 'target': '0x3cfa790', 'check': 'NOT PROVEN: compiled callee has [224] bytes, destination 333 (core::ptr::drop_in_place<VoteTrackerInner<ColdHardQuorumPolicy,u64,(),Validator,NoVoter,())'}, {'offset': 878, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_Unwind_Resume', 'target': '_Unwind_Resume', 'check': 'same import'}, {'offset': 910, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x635de30', 'check': 'registered body node115-native-w3-tls-0320'}, {'offset': 922, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr121drop_in_place$LT$alt_state_decode..L1Map$LT$alt_state_decode..CValidator$C$alt_state_decode..bridge..DepositStats$GT$$GT$', 'target': '0x3cf24f0', 'check': 'compiled callee equals the 39-byte destination outside its operands'}, {'offset': 934, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr246drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$alt_state_decode..UserNonce$C$alt_state_decode..Hash32$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$alt_state_decode..Signature$GT$$GT$', 'target': '0x3cff560', 'check': 'compiled callee equals the 321-byte destination outside its operands'}, {'offset': 946, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr227drop_in_place$LT$alt_state_decode..VoteTrackerInner$LT$alt_state_decode..ColdHardQuorumPolicy$C$alt_state_decode..UserNonce$C$alt_state_decode..Hash32$C$alt_state_decode..Validator$C$alt_state_decode..NoVoter$C$$LP$$RP$$GT$$GT$', 'target': '0x3cfc440', 'check': 'NOT PROVEN: compiled callee has [216] bytes, destination 321 (core::ptr::drop_in_place<VoteTrackerInner<ColdHardQuorumPolicy,UserNonce,Hash32,Validator,)'}, {'offset': 958, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4core3ptr104drop_in_place$LT$alt_state_decode..L1Map$LT$alt_state_decode..UserNonce$C$alt_state_decode..Time$GT$$GT$', 'target': '0x3d16410', 'check': 'compiled callee equals the 171-byte destination outside its operands'}, {'offset': 966, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup', 'target': '0x1680cab', 'check': 'compiled callee equals the 20-byte destination outside its operands'}]}]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_PROPOSED_WINDOW_EXACT = {'replaces': {'shard': 'research/byte-windows/vaults-p01.json', 'id': 'node115-i3925-p01-3d09390', 'comparison_mode': 'extent-mismatch'}, 'window': {'id': 'node115-i3906-dec24-w19-3d09390', 'component': 'foundation', 'target': 'node115', 'dependency': 'rust-core', 'label': 'core::ptr::drop_in_place::<Bridge2>, third copy, with the deposit vote tracker drop inline (0x3d09390)', 'start': 64000912, 'end': 64001882, 'target_body_sha256': '0d8331f8f24f1289c220f5af8a9fce5ba2455b313b7a3c428052e79a357d057c', 'source': {'path': 'research/work-items/RE-001-i3906-foundation-dec24-wave19/bodies.bin', 'encoding': 'binary', 'offset': 0, 'length': 970, 'body_sha256': '0ce18976eeb2e9fedb0ab984cadb72f1854c9c62e2a658ae8ffb154cb1951ecf'}, 'source_kind': 'Rust 1.95.0 ThinLTO rebuild', 'boundary_basis': 'Complete #115 FDE equal to one compiler function outside its checked operands', 'evidence': 'research/work-items/RE-001-i3906-foundation-dec24-wave19/records.json', 'relocations': {'path': 'research/work-items/RE-001-i3906-foundation-dec24-wave19/records.json', 'pointer': ['records', 0, 'relocations']}}}

def proposed_window_exact_mismatch(value):
    return None if value == EXPECTED_PROPOSED_WINDOW_EXACT else 'proposed-window.json'

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('self-test', 'rebuild', 'write', 'register'):
        parser.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    target = Target((ROOT / PLAN['target']).read_bytes())
    if args.rebuild or args.write:
        bodies, records = rebuild(target)
        text = (json.dumps({'target_sha256': PLAN['target_sha256'], 'compiler': 'rustc 1.95.0 (59807616e 2026-04-14)',
                            'records': records}, indent=1) + '\n').encode()
        if args.write:
            (HERE / 'bodies.bin').write_bytes(bodies)
            (HERE / 'records.json').write_bytes(text)
        need((HERE / 'bodies.bin').read_bytes() == bodies and (HERE / 'records.json').read_bytes() == text, 'rebuild differs')
        print('two builds agree with bodies.bin and records.json')
    bodies, document = (HERE / 'bodies.bin').read_bytes(), json.loads((HERE / 'records.json').read_bytes())
    need(not records_exact_mismatch(json.loads((HERE / 'records.json').read_text())), 'records.json exact mismatch')
    need(not proposed_window_exact_mismatch(json.loads((HERE / 'proposed-window.json').read_text())), 'proposed-window.json exact mismatch')
    check(target, bodies, document)
    for r in document['records']:
        print('%#x..%#x %d bytes, %d raw-equal, 0 differences outside %d operand bytes'
              % (r['start'], r['end'], r['end'] - r['start'], r['raw_equal_bytes'], r['relocation_bytes']))
        for row in r['relocations'] if args.rebuild or args.write else ():
            print('  +%d kind %d %s -> %s: %s' % (row['offset'], row['kind'], row['symbol'][:60], row['target'], row['check']))
    if args.self_test:
        for kind, number in sorted(controls(target, bodies, document).items()):
            print('rejected: %s (%d)' % (kind, number))
    if args.register:
        register(bodies, document)


if __name__ == '__main__':
    try:
        main()
    except Failed as error:
        sys.exit('FAILED: %s' % error)
