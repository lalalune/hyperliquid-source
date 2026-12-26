#!/usr/bin/env python3
"""Check rebuilt functions against complete node #115 FDEs. Static only: neither the node nor a probe is run.

  verify.py                 recheck bodies.bin and records.json against the target
  verify.py --self-test     the same, plus the negative controls
  verify.py --rebuild       also compile the harness twice (separate directories, empty CARGO_HOME) and compare
  verify.py --write         rebuild and write bodies.bin and records.json
  verify.py --register      write the packet's windows to its own shard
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
SHARD = 'research/byte-windows/fp-foundation-3906-dec24-%s.json' % HERE.name.rsplit('-', 1)[1]
FLAGS = ['--edition=2021', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings']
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


def texts(heads, content, rows, section, offset):
    """A table of pointers to texts, such as the arms of a match over an enum, named by the bytes of each text."""
    if offset or not 0 < section < len(heads) or not rows.get(section) or heads[section][5] != 8 * len(rows[section]):
        return ''
    out = []
    for i, (at, kind, symbol, addend) in enumerate(sorted(rows[section], key=lambda f: f[0])):
        if kind != 1 or at != 8 * i or not 0 < symbol[2] < len(heads) or heads[symbol[2]][2] & 5 or rows.get(symbol[2]):
            return ''
        text = content(heads[symbol[2]])[symbol[3] + addend:]
        if heads[symbol[2]][2] & 0x30 == 0x10:  # mergeable entries of one size
            text = text[:heads[symbol[2]][9]]
        if not 0 < len(text) <= 64:
            return ''
        out.append(text.hex())
    return 'texts:' + ' '.join(out)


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
            while path.name.split('-')[0] in ('libstd', 'libcore', 'liballoc', 'libcompiler_builtins') and at < len(data):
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
                at_offset = symbol[3] + addend + 4
                pool = heads[symbol[2]] if rkind == 2 and symbol[1] in (0, 3) and 0 < symbol[2] < count else None
                behind = int(bool(pool and pool[2] & 0x30 == 0x10 and at_offset % pool[9] == pool[9] - 1))
                if behind:  # a constant of the literal pool, read by an instruction with one immediate byte after the operand
                    label = constant(heads, content, rows, symbol[2], at_offset + 1)
                elif symbol[1] == 3:  # section symbol plus offset
                    at_offset = symbol[3] + addend + 4
                    label = (owner.get((symbol[2], at_offset), '') or constant(heads, content, rows, symbol[2], at_offset)
                             or jump_table(heads, rows, symbol[2], at_offset, owner)
                             or vtable(heads, content, rows, symbol[2], at_offset, owner) or texts(heads, content, rows, symbol[2], at_offset) or variable(symbol[2], at_offset))
                elif rkind == 2 and not symbol[2] and symbol[0].startswith('anon.') and addend != -4:
                    label = '%s+%d' % (symbol[0], addend + 4)  # inside a constant of another object
                elif rkind == 2 and not symbol[2] and plain(symbol[0]) in PLAN['data']:  # a static variable of another object
                    label = 'static:%s+%d' % (symbol[0], addend + 4)
                elif rkind not in GOT_KINDS and (symbol[1] == 1 or symbol[1] == 0 and symbol[2]):
                    label = (constant(heads, content, rows, symbol[2], symbol[3] + addend + 4)
                             or jump_table(heads, rows, symbol[2], symbol[3] + addend + 4, owner)
                             or vtable(heads, content, rows, symbol[2], symbol[3] + addend + 4, owner)
                             or texts(heads, content, rows, symbol[2], symbol[3] + addend + 4)
                             or variable(symbol[2], symbol[3] + addend + 4))
                past = behind
                if not label and rkind not in GOT_KINDS and symbol[1] in (1, 3):  # one immediate byte follows the operand
                    label = variable(symbol[2], symbol[3] + addend + 5)
                    past = int(bool(label))
                fields.append({'offset': offset - value, 'width': 4, 'kind': rkind, 'addend': -4 - past, 'symbol': label})
                if rkind == TLS_KIND:
                    fields[-1]['relaxation'] = 'gottpoff-ie-le'
        out[name] = (content(heads[section])[value:value + size], fields)
    return out


def compile_harness(folder):
    """Offline Cargo build of the harness with an empty CARGO_HOME. Linking is replaced by /bin/true."""
    folder.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CARGO', 'RUSTFLAGS'))}
    env.update(CARGO_HOME=str(folder / 'empty-cargo-home'), CARGO_INCREMENTAL='0')
    (folder / 'empty-cargo-home').mkdir()
    need('registry+' not in (HERE / 'harness/Cargo.lock').read_text(), 'registry dependency')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-q', '--release', '--offline', '--locked', '-j4',
                    '--target=x86_64-unknown-linux-gnu', '--manifest-path', str(HERE / 'harness/Cargo.toml'),
                    '--target-dir', str(folder / 'target'), '--', '-Csave-temps', '-Clinker=true'],
                   env=env, check=True, stderr=subprocess.DEVNULL)
    found, shared = collections.defaultdict(list), {}
    for path in sorted((folder / 'target').glob('*/release/deps/probe[.-]*.rcgu.o')):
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
    if row['symbol'].startswith('texts:'):
        for i, text in enumerate(map(bytes.fromhex, row['symbol'][6:].split(' '))):
            at = target.relative.get(va + 8 * i)
            need(row['kind'] == 2 and at and target.read(at, len(text)) == text, 'text %d of the table at %#x' % (i, va))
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
    if row['symbol'].startswith('texts:'):
        return dict(row, check='the node has a table of pointers to the same %d texts there' % (row['symbol'].count(' ') + 1))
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
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': windows}, indent=1) + '\n')
    for name, stale in PLAN.get('replaces', {}).items():  # retire the near misses this packet supersedes
        path = ROOT / name
        rows = json.loads(path.read_bytes())
        kept = [w for w in rows['windows'] if w['id'] not in stale]
        if len(kept) != len(rows['windows']):
            rows['windows'] = kept
            path.write_text(json.dumps(rows, separators=(',', ':'), ensure_ascii=False) + '\n')
    path = ROOT / 'research/byte-windows.json'
    index = json.loads(path.read_bytes())
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('bodies.bin', 'records.json'):
        index['evidence_sha256']['%s/%s' % (REL, name)] = sha((HERE / name).read_bytes())
    path.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n')


EXPECTED_OFFLINE_EXACT = ['two builds agree with bodies.bin and records.json', '0x23fcd50..0x23fd47e 1838 bytes, 1704 raw-equal, 0 differences outside 144 operand bytes', '  +151 kind 9 memcmp -> memcmp: same import', '  +355 kind 4 _ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16bin -> 0x24c65e0: compiled callee equals the 459-byte destination outside its operands', '  +538 kind 4 _ZN2up6callee3cap -> 0x2a82220: NOT PROVEN: compiled callee has [956] bytes, destination 914 (Open-order cap with compact volume fold)', '  +677 kind 4 _ZN4core3ptr37drop_in_place$LT$up..place..Error$GT$ -> 0x44e0810: NOT PROVEN: compiled callee has [459] bytes, destination 842 (Action wire error_drop error drop copy (c44e0810 copy) at 0x44e0810)', '  +714 kind 4 _ZN2up6callee3row -> 0x23ddd90: NOT PROVEN: compiled callee has [903] bytes, destination 1483 (exact copy of node115-perp-order-rows-58ec4f0 (0x58ec4f0); every callee and data referent )', '  +780 kind 4 _ZN2up4rmap18L1Map$LT$K$C$V$GT$5entry -> 0x2dbb380: NOT PROVEN: compiled callee has [984] bytes, destination 885 (foundation L1Map entry (0x2dbb380))', '  +793 kind 4 _ZN2up4rmap18Entry$LT$K$C$V$GT$10or_default -> 0x2422cd0: NOT PROVEN: compiled callee has [451] bytes, destination 472 (foundation base/src/l1_map Entry::or_default monomorphization (RE-012-node115-wave20-fp-ba)', '  +825 kind 9 memcpy -> memcpy: same import', '  +851 kind 4 _ZN2up4rmap18L1Map$LT$K$C$V$GT$6insert -> 0x2dc7690: NOT PROVEN: compiled callee has [1009] bytes, destination 1087 (exact copy of node115-foundation-insert-wide-2dc7250 (0x2dc7250); every callee and data re)', '  +955 kind 9 _rjem_sdallocx -> 0x635de30: registered body node115-native-w3-tls-0320', '  +1005 kind 9 _rjem_sdallocx -> 0x635de30: registered body node115-native-w3-tls-0320', '  +1053 kind 4 _ZN2up6callee5count -> 0x23fcb20: NOT PROVEN: compiled callee has [170] bytes, destination 545 (Large perp and spot engine saturation and selected-owner insertion counters (0x23fcb20))', '  +1095 kind 4 _ZN2up6callee4hash -> 0x421dc00: NOT PROVEN: compiled callee has [46] bytes, destination 1393 (L1 transaction hash from chain, height, index and sub-index: ABI or MessagePack keccak256,)', '  +1150 kind 9 _rjem_sdallocx -> 0x635de30: registered body node115-native-w3-tls-0320', '  +1188 kind 9 _rjem_sdallocx -> 0x635de30: registered body node115-native-w3-tls-0320', '  +1375 kind 9 memcpy -> memcpy: same import', '  +1478 kind 9 _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one -> 0x59630a0: compiled callee equals the 100-byte destination outside its operands', '  +1508 kind 9 memcpy -> memcpy: same import', '  +1554 kind 9 _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one -> 0x59630a0: compiled callee equals the 100-byte destination outside its operands', '  +1584 kind 9 memcpy -> memcpy: same import', "  +1655 kind 2 const:63616c6c65642060526573756c743a3a756e77726170282960206f -> 0x7d3212: the node has the same constant b'called `Result::unwrap()` on an `Err` value' there", '  +1662 kind 2 vtable:&_ZN4core3ptr37drop_in_place$LT$up..place..Error$GT$  -> 0x648c5f8: NOT PROVEN: the node has the same vtable words there, and 0 of 2 functions are equal outside their operands', '  +1669 kind 2 location:l1/src/dex_registry/clearinghouses.rs:11:29 -> 0x648b990: the node has the same panic location there', '  +1688 kind 9 _RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed -> 0x1680c30: compiled callee equals the 82-byte destination outside its operands', '  +1706 kind 4 _ZN4core3ptr37drop_in_place$LT$up..place..Event$GT$ -> 0x2429fd0: NOT PROVEN: compiled callee has [871] bytes, destination 1197 (Exchange record drop in place, 8 table entries, 632 B element)', '  +1714 kind 9 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x1680cab: compiled callee equals the 20-byte destination outside its operands', '  +1730 kind 4 _ZN4core3ptr37drop_in_place$LT$up..place..Event$GT$ -> 0x2429fd0: NOT PROVEN: compiled callee has [871] bytes, destination 1197 (Exchange record drop in place, 8 table entries, 632 B element)', '  +1738 kind 9 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x1680cab: compiled callee equals the 20-byte destination outside its operands', '  +1754 kind 4 _ZN4core3ptr35drop_in_place$LT$up..place..Row$GT$ -> 0x2437740: NOT PROVEN: compiled callee has [196] bytes, destination 297 (exact copy of node115-fp-i3927-w8-drop-str2-vec168-str-2c98f10 (0x2c98f10); every callee a)', '  +1772 kind 4 _ZN4core3ptr37drop_in_place$LT$up..place..Error$GT$ -> 0x44e0810: NOT PROVEN: compiled callee has [459] bytes, destination 842 (Action wire error_drop error drop copy (c44e0810 copy) at 0x44e0810)', '  +1780 kind 9 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x1680cab: compiled callee equals the 20-byte destination outside its operands', '  +1796 kind 4 _ZN4core3ptr35drop_in_place$LT$up..place..Row$GT$ -> 0x2437740: NOT PROVEN: compiled callee has [196] bytes, destination 297 (exact copy of node115-fp-i3927-w8-drop-str2-vec168-str-2c98f10 (0x2c98f10); every callee a)', '  +1809 kind 4 _Unwind_Resume -> _Unwind_Resume: same import', '  +1815 kind 9 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x1680cab: compiled callee equals the 20-byte destination outside its operands', '  +1826 kind 4 _ZN4core3ptr38drop_in_place$LT$up..place..Common$GT$ -> 0x243a3b0: compiled callee equals the 62-byte destination outside its operands', '  +1834 kind 4 _Unwind_Resume -> _Unwind_Resume: same import', 'rejected: calls moved one byte off an FDE start (20)', 'rejected: changed bodies file (1)', 'rejected: changed node (1)', 'rejected: changed source digest (1)', 'rejected: changed target digest (1)', 'rejected: moved extent (1)', 'rejected: omitted fields (36)', 'rejected: one-bit code changes (1694)', 'rejected: starts inside an FDE (1)', 'rejected: truncated bodies (1)']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
