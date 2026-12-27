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


class Failed(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Failed(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def plain(symbol):
    """A symbol without its crate-dependent hash and ThinLTO suffix."""
    return re.sub(r'17h[0-9a-f]{16}E', '', re.sub(r'\.llvm\.\d+$', '', symbol))


class Target:
    def __init__(self, data):
        need(sha(data) == PLAN['target_sha256'], 'target digest')
        self.data = data
        at, count = struct.unpack_from('<Q', data, 32)[0], struct.unpack_from('<H', data, 56)[0]
        heads = [struct.unpack_from('<IIQQQQQQ', data, at + 56 * i) for i in range(count)]
        self.loads = [(h[3], h[2], h[5]) for h in heads if h[0] == 1]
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
    """A short read-only constant, named by its bytes. Anything else stays unnamed and bind() rejects it."""
    if not 0 < section < len(heads) or heads[section][1] != 1 or heads[section][2] & 5 or rows.get(section):
        return ''
    data = content(heads[section])[offset:]
    return 'const:' + data.hex() if 0 < len(data) <= 64 else ''


def functions(path):
    """Every function of a compiler object: name -> (body, relocations with their defining symbol)."""
    data = path.read_bytes()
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
    rows = collections.defaultdict(list)
    for h in heads:
        if h[1] == 4:
            for offset, info, addend in struct.iter_unpack('<QQq', content(h)):
                rows[h[7]].append((offset, info & 0xffffffff, symbols[info >> 32], addend))
    out = {}
    for name, kind, section, value, size in symbols:
        if kind != 2 or not size or not 0 < section < count:
            continue
        fields = []
        for offset, rkind, symbol, addend in sorted(rows[section], key=lambda r: r[0]):
            if value <= offset < value + size:
                label = symbol[0]
                if symbol[1] == 3:  # section symbol plus offset
                    at_offset = symbol[3] + addend + 4
                    label = owner.get((symbol[2], at_offset), '') or constant(heads, content, rows, symbol[2], at_offset)
                elif symbol[1] == 1:
                    label = constant(heads, content, rows, symbol[2], symbol[3] + addend + 4)
                fields.append({'offset': offset - value, 'width': 4, 'kind': rkind, 'addend': -4, 'symbol': label})
        out[name] = (content(heads[section])[value:value + size], fields)
    return out


def compile_case(case, folder):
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
    found = collections.defaultdict(list)
    for path in sorted((folder / 'target').glob('*/release/deps/probe.*.rcgu.o')):
        if '.no-opt.' not in path.name:
            for name, value in functions(path).items():
                if value not in found[name]:
                    found[name].append(value)
    need(found, 'no objects')
    return found


def rebuild(target):
    """Compile every case twice and return records and bodies."""
    with tempfile.TemporaryDirectory() as tmp:
        jobs = [(case, Path(tmp) / ('%s-%d' % (case['name'], i))) for case in PLAN['cases'] for i in (0, 1)]
        with ThreadPoolExecutor(4) as pool:
            built = list(pool.map(lambda job: compile_case(*job), jobs))
    bodies, records = b'', []
    for number, case in enumerate(PLAN['cases']):
        pair = []
        for found in built[2 * number:2 * number + 2]:
            # Instances of one generic function share the readable part of their name, so choose by size.
            size = len(target.body(int(case['starts'][0], 16)))
            hits = [(n, *v) for n in found if re.search(case['symbol'], n) for v in found[n] if len(v[0]) == size]
            need(len(hits) == 1, '%s: %d candidates' % (case['name'], len(hits)))
            pair.append(hits[0])
        need([(plain(n), b, [plain(r['symbol']) for r in f]) for n, b, f in pair[:1]]
             == [(plain(n), b, [plain(r['symbol']) for r in f]) for n, b, f in pair[1:]],
             case['name'] + ': the two builds differ')
        name, body, fields = pair[0]
        for start in case['starts']:
            native = target.body(int(start, 16))
            need(len(native) == len(body), '%s: %d against %d bytes' % (start, len(body), len(native)))
            rows = [bind(target, int(start, 16), dict(row), built[2 * number]) for row in fields]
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
    va = at + 4 + struct.unpack('<i', target.read(at, 4))[0]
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
        out[row['offset']:row['offset'] + 4] = bytes(4)
    return bytes(out)


def bind(target, start, row, found):
    """Check the node's destination against what the compiler's symbol denotes."""
    va, imported = destination(target, start, row)
    if imported:
        need(imported == row['symbol'], 'import %s for %s' % (imported, row['symbol']))
        return dict(row, target=imported, check='same import')
    row['target'] = hex(va)
    if row['symbol'].startswith('const:'):
        return dict(row, check='the node has the same constant %r there' % bytes.fromhex(row['symbol'][6:]).decode())
    if row['symbol'].startswith('_rjem_'):
        window = next(w for w in registry() if w['start'] == va)
        need(row['symbol'] in window['label'], 'allocator entry')
        return dict(row, check='registered body ' + window['id'])
    need(row['symbol'] in found, 'no compiled body for ' + row['symbol'])
    native = target.body(va)
    if any(len(b) == len(native) and masked(b, f) == masked(native, f) for b, f in found[row['symbol']]):
        return dict(row, check='compiled callee equals the %d-byte destination outside its operands' % len(native))
    window = next((w for w in registry() if w['start'] == va), None)
    sizes = [len(b) for b, _ in found[row['symbol']]]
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
    for name, stale in PLAN.get('replaces', {}).items():  # retire the near miss this packet supersedes
        path = ROOT / name
        rows = json.loads(path.read_bytes())
        kept = [w for w in rows['windows'] if w['id'] != stale]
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


EXPECTED_OFFLINE_LOG_EXACT = ['two builds agree with bodies.bin and records.json', '0x2789b10..0x2789fe2 1234 bytes, 1151 raw-equal, 0 differences outside 84 operand bytes', '  +62 kind 9 _rjem_malloc -> 0x6355830: registered body node115-native-w3-tls-0315', '  +81 kind 9 _RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error -> 0x141e264: compiled callee equals the 21-byte destination outside its operands', "  +279 kind 2 const:4356616c696461746f72 -> 0x5ee141: the node has the same constant 'CValidator' there", '  +284 kind 4 _ZN105_$LT$$RF$mut$u20$rmp_serde..decode..Deserializer$LT$R$ -> 0x17bf4a0: compiled callee equals the 989-byte destination outside its operands', '  +338 kind 4 _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner -> 0x1c3e1f0: compiled callee equals the 5835-byte destination outside its operands', '  +668 kind 9 _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one -> 0x43bbb80: compiled callee equals the 100-byte destination outside its operands', '  +717 kind 4 _ZN4case18L1Map$LT$K$C$V$GT$16from_unique_rows -> 0x2da9a70: NOT PROVEN: compiled callee has [587] bytes, destination 588 (L1Map from_unique_rows for a row layout read from the node [stand-in types] (0x2da9a70))', '  +962 kind 9 _rjem_sdallocx -> 0x635de30: registered body node115-native-w3-tls-0320', '  +980 kind 4 _ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$ -> 0x2470ac0: NOT PROVEN: compiled callee has [845] bytes, destination 845 (core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layout-equival)', '  +1047 kind 9 _rjem_sdallocx -> 0x635de30: registered body node115-native-w3-tls-0320', "  +1075 kind 2 const:6475706c6963617465206b6579 -> 0x5f7454: the node has the same constant 'duplicate key' there", '  +1085 kind 4 _ZN66_$LT$rmp_serde..decode..Error$u20$as$u20$serde_core..de -> 0x18bdb30: compiled callee equals the 122-byte destination outside its operands', '  +1133 kind 4 _ZN4core3ptr68drop_in_place$LT$$LP$case..CValidator$C$case.. -> 0x22fc480: compiled callee equals the 44-byte destination outside its operands', '  +1165 kind 9 _rjem_sdallocx -> 0x635de30: registered body node115-native-w3-tls-0320', '  +1173 kind 4 _Unwind_Resume -> _Unwind_Resume: same import', '  +1179 kind 9 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x1680cab: compiled callee equals the 20-byte destination outside its operands', '  +1195 kind 4 _ZN4core3ptr62drop_in_place$LT$$LP$case..User$C$case..Valida -> 0x2776000: compiled callee equals the 44-byte destination outside its operands', '  +1203 kind 9 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x1680cab: compiled callee equals the 20-byte destination outside its operands', '  +1216 kind 4 _ZN4core3ptr91drop_in_place$LT$alloc..vec..Vec$LT$$LP$case.. -> 0x2778440: compiled callee equals the 219-byte destination outside its operands', '  +1224 kind 4 _Unwind_Resume -> _Unwind_Resume: same import', '  +1230 kind 9 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x1680cab: compiled callee equals the 20-byte destination outside its operands', 'rejected: calls moved one byte off an FDE start (12)', 'rejected: changed bodies file (1)', 'rejected: changed node (1)', 'rejected: changed source digest (1)', 'rejected: changed target digest (1)', 'rejected: moved extent (1)', 'rejected: omitted fields (21)', 'rejected: one-bit code changes (1150)', 'rejected: starts inside an FDE (1)', 'rejected: truncated bodies (1)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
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
