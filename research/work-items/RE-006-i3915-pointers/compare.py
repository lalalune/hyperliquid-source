"""Node #115 static replay of Rust orderbook reader data and its referents."""
import argparse
from bisect import bisect_left
from collections import Counter
from copy import deepcopy
import csv
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from cases import CASES, DEPENDENCY, INTERIORS, PROBES, TLS
from source import check, extract, sha

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = 'research/data-windows/ob-pointers.json'
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership
import byte_progress

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Existing linked sysroot placements. The chosen offsets each cover the entire
# get_or_init_slow FDE, with one direct call to the same getrandom body.
SLOW = {0x26a0430: 50616, 0x3f11000: 123873, 0x4e39080: 191168}
LOCAL_RS = {0x29af3c0: 0x6443cf0, 0x3f13310: 0x647dc58, 0x4f0a070: 0x649f858}
DS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def rip(instr):
    pc, size, _, operands = instr
    m = ownership.RIP.search(operands)
    if m:
        return pc + size + int(m[2], 0) * (1 if m[1] == '+' else -1)


def corrupt(body, i):
    return body[:i] + bytes([body[i] ^ 1]) + body[i+1:]


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('accepted corruption in ' + fn.__name__)


def equal(x, y):
    check(x == y, 'unequal bytes or extent')


def match_body(source, observed, layout, actual):
    equal(source, observed)
    equal(layout, actual)


def check_referents(node, fields, layout, addr):
    """Match all pointed-to bytes, even where two tables have identical raw lengths."""
    for field in fields:
        va = layout[addr + field['offset']][1]
        expected = bytes.fromhex(field['controls']) if 'controls' in field else field['text'].encode()
        equal(expected, node.read(va, len(expected), '.rodata'))


def check_array(ins, n):
    # #115 visitor paths pass (slice ptr, length) in (rcx,r8d) with a
    # hidden result pointer or in (rdx,ecx) with a register result.
    dst = ins[0][3].split(',')[0]
    count = {'rcx': 'r8d', 'rdx': 'ecx'}.get(dst)
    check(count and ins[0][2] == 'lea', 'array register')
    end = next(j for j in range(1, 5) if ins[j][2] == 'call')
    values = [op.split(', ')[1] for _, _, m, op in ins[1:end]
              if m == 'mov' and op.startswith(count + ', ')]
    check(len(values) == 1 and int(values[0], 0) == n, 'slice length')
    check(all(m in ('mov', 'lea') and not op.startswith(dst + ', ')
              for _, _, m, op in ins[1:end]), 'slice data flow')
    return int(ins[end][3], 0)


def bind_callback(field, addr, slow, tls_offset):
    """AMD64 GOTTPOFF IE to LE MOV/ADD relaxations and one PLT32 call."""
    code = bytearray.fromhex(field['code'])
    sites = [(f['offset'], f['kind'], f['addend']) for f in field['code_rela']]
    check(len(code) == 60 and sites == [(3, 22, -4), (43, 22, -4), (51, 4, -4)], 'FnOnce extent/RELA')
    for offset, old, new in [(3, '488b0d', '48c7c1'), (43, '48033d', '488dbf')]:
        check(code[offset-3:offset+4] == bytes.fromhex(old) + bytes(4), 'TLS source')
        code[offset-3:offset+4] = bytes.fromhex(new) + struct.pack('<i', tls_offset)
    check(code[50:55] == b'\xe8' + bytes(4), 'PLT32 source')
    struct.pack_into('<i', code, 51, slow - addr - 55)
    return bytes(code)


class Node(ownership.Image):
    def __init__(self):
        super().__init__(ownership.TARGET.read_bytes())
        check(ownership.SHA == SHA, 'wrong release')
        self.fdes = dict(ownership.load_fdes(self.data))
        _, off, size = self.sections['.rela.dyn']
        self.dynamic = {}
        for va, info, add in struct.iter_unpack('<QQq', self.data[off:off+size]):
            check(va not in self.dynamic, 'repeated dynamic site')
            self.dynamic[va] = (info, add)
        self.slots = sorted(self.dynamic)
        self.slow = (HERE.parent / 'RE-002-i3929-sysroot-peer-relocations/placed.bin').read_bytes()

    def read(self, va, n, section):
        check(n and self.within(va, section) and self.within(va+n-1, section), f'extent {va:#x}')
        pos = self.offset(va)
        return self.data[pos:pos+n]

    def frame(self, start):
        return self.read(start, self.fdes[start] - start, '.text')

    def instructions(self, start):
        ins = list(DS.disasm_lite(self.frame(start), start))
        check(ins[-1][0] + ins[-1][1] == self.fdes[start], 'short disassembly')
        return ins

    def relocations(self, start, n):
        return {a: self.dynamic[a] for a in self.slots[bisect_left(self.slots, start):
                                                      bisect_left(self.slots, start+n)]}

    def helper(self, pc, kind):
        # Confirm the called routine actually loads the expected error format.
        prefix = {'fields': b'unknown field ', 'variants': b'unknown variant ',
                  'length': b'invalid length '}[kind]
        sites = []
        for ins in self.instructions(pc):
            va = rip(ins)
            if va and self.within(va, '.rodata') and self.read(va+1, len(prefix), '.rodata') == prefix:
                sites.append(hex(va))
        check(sites, f'unexpected error helper {pc:#x}: {kind}')
        return dict(callee=hex(pc), format_addresses=sites)

    def witness(self, a, s, kind, n):
        ins = self.instructions(s)
        i = next(j for j, instr in enumerate(ins) if rip(instr) == a)
        seq = ins[i:i+8]
        result = dict(fde=hex(s), end=hex(self.fdes[s]), site=hex(seq[0][0]))
        if kind in ('fields', 'variants'):
            call = check_array(seq, n//16)
            result.update(self.helper(call, kind))
            reject(check_array, seq, n//16-1)
            reject(check_array, seq, n//16+1)
        if kind in ('index', 'length'):
            vtable = next(rip(x) for x in seq[1:3] if x[2] == 'lea' and rip(x))
            check(n == 16 and self.read(vtable, 32, '.data.rel.ro') == struct.pack('<4Q', 0, 16, 8, 0)
                  and self.relocations(vtable, 32) == {vtable+24: (8, 0x5c4f180)}, 'Expected for &str')
            result['expected_vtable'] = hex(vtable)
            if kind == 'length':
                call = next(int(op, 0) for _, _, m, op in seq[1:5] if m == 'call')
                result.update(self.helper(call, kind))
        if kind == 'tls':
            local_key, _, _, tab = TLS[a]
            check(seq[0][3].startswith('rdi, ') and seq[2][2:] == ('call', hex(local_key))
                  and [rip(seq[j]) for j in (3, 5)] == [tab+16, tab], 'TLS to table chain')
            result.update(local_key_with=hex(local_key), table=hex(tab))
        if kind == 'map':
            if a+16 in INTERIORS:
                check(rip(ins[i-1]) == a+16 and seq[0][3].startswith('r8, ')
                      and ins[i-1][3].startswith('rsi, ') and seq[3][3].endswith('ptr [r8]')
                      and seq[5][3].endswith('ptr [rsi]'), 'two 16-byte half loads')
                result['interior'] = hex(a+16)
            else:
                check(seq[0][2] == seq[2][2] == 'movups' and rip(seq[2]) == a+16, 'table copy')
        raw = ins[i-2:i+8]
        result['instructions'] = [f'{pc:#x} {self.read(pc, size, ".text").hex()} {m} {op}'.strip()
                                  for pc, size, m, op in raw]
        return result

    def tls(self, a, evidence):
        local, fn, slow, _ = TLS[a]
        field, = evidence['sources']['tls']['fields']
        # The signed allocation is independently attested by clap RandomState.
        prior = HERE.parent / 'RE-002-node115-clap-randomstate-tls-link'
        before = bytes.fromhex(field['code'])
        equal(before, (prior / 'source-code.bin').read_bytes())
        displacement = json.loads((prior / 'linked-comparison.json').read_bytes())['placement_evidence']['tls']['displacement']
        check(displacement == -1104, 'TLS spacing')
        code = bind_callback(field, fn, slow, displacement)
        equal(code, self.frame(fn))
        alt = bytes.fromhex(evidence['alternate_tls']['code'])
        check(len(alt) == 48 and len(alt) != len(code), 'negative FnOnce')
        reject(equal, self.frame(fn), bind_callback(field, fn, slow, displacement+8))
        for other in SLOW.keys() - {slow}:
            reject(equal, self.frame(fn), bind_callback(field, fn, other, displacement))
        for j in range(len(code)):
            reject(equal, corrupt(code, j), self.frame(fn))
        start = SLOW[slow]
        equal(self.frame(slow), self.slow[start:start+83])
        check((0x5c9fdb0, 'call') in [(int(x, 0), m) for _, _, m, x in self.instructions(slow)
                                     if m == 'call' and x.startswith('0x')], 'getrandom path')
        # Validate both LocalKey::with relocations and the GOT destination.
        local_body = bytearray.fromhex(evidence['local_key_with'])
        location = LOCAL_RS[local]
        for pos, target in [(35, location), (41, 0x64e09a8)]:
            check(local_body[pos:pos+4] == bytes(4), 'LocalKey::with source')
            struct.pack_into('<i', local_body, pos, target-local-pos-4)
        equal(local_body, self.frame(local))
        path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/thread/local.rs'
        equal(self.read(self.relative[location], len(path), '.rodata'), path)
        equal(self.read(location+8, 16, '.data.rel.ro'), struct.pack('<QII', len(path), 479, 25))
        check(self.dynamic[0x64e09a8] == (8, 0x5c9d1c0), 'panic_access_error GOT')
        return dict(callback=hex(fn), slow=hex(slow), tls_offset=displacement,
                    raw_callback_equal=sum(x == y for x, y in zip(before, code)),
                    placed_callback=code.hex(), local_key_with=hex(local),
                    placed_local_key_with=local_body.hex(), location=hex(location),
                    short_candidate_rejected=len(alt))


def compare(node, sources, blob, refs, verbose=True):
    rows, controls, destinations = [], Counter(), set()
    starts = {a for a, _, _ in CASES} | INTERIORS
    check(len(starts) == 54 and set(sources['sources']) == set(PROBES), 'case list')
    check({int(r['address'], 16) for r in refs} == starts, 'reference coverage')
    for a, f, key in CASES:
        owner, label, kind = PROBES[key]
        src = sources['sources'][key]
        size, pos = src['size'], src['source_offset']
        raw = blob[pos:pos+size]
        target = node.read(a, size, '.data.rel.ro')
        check(len(raw) == size and sha(raw) == src['body_sha256'], 'source hash')
        use = node.witness(a, f, kind, size)
        if kind in ('fields', 'variants'):
            controls['short_long_field_count'] += 2
        declaration, = [r for r in refs if int(r['address'], 16) == a and int(r['function'], 16) == f]
        layout = node.relocations(a, size)
        check(all(typ == 8 for typ, _ in layout.values()), 'non-relative relocation')
        expected = {a + field['offset']: (8, node.relative[a + field['offset']])
                    for field in src['fields']}
        match_body(raw, target, expected, layout)
        for j in range(size):
            reject(match_body, corrupt(raw, j), target, expected, layout)
        controls['byte_flips'] += size
        for damaged in [raw[:-1], raw + bytes(1)]:
            reject(match_body, damaged, target, expected, layout)
        controls['short_long_body'] += 2
        relocations = []
        row = dict(address=hex(a), size=size, component=owner, probe=key,
                   source_offset=pos, source_body_sha256=sha(raw), target_body_sha256=sha(target),
                   target_raw=target.hex(), raw_equal=True, relocations=relocations,
                   witness=use, base_user=declaration['window'])
        for field in src['fields']:
            slot = a + field['offset']
            va = node.relative[slot]
            check(raw[field['offset']:field['offset']+8] == bytes(8), 'nonzero relocation word')
            relocations.append(dict(offset=field['offset'], width=8, kind=8, addend=va))
            for wrong in [(8, va+1), (1, va), None]:
                bad = expected.copy()
                if wrong:
                    bad[slot] = wrong
                else:
                    del bad[slot]
                reject(match_body, raw, target, bad, layout)
            controls['addend_kind_missing'] += 3
            if kind == 'tls':
                check(va == TLS[a][1], 'wrong FnOnce')
                row['tls'] = node.tls(a, sources)
                controls['fn_once_byte_flips'] += 60
                controls['fn_once_extent_tls_offset_and_peers'] += 4
                continue
            referent = bytes.fromhex(field['controls']) if kind == 'map' else field['text'].encode()
            if kind == 'map':
                check(va == 0x450150 and referent == b'\xff' * 16, 'empty control group')
            else:
                length, = struct.unpack_from('<Q', raw, field['offset'] + 8)
                check(length == len(referent), 'Rust str byte length')
            captured = node.read(va, len(referent), '.rodata')
            equal(referent, captured)
            for j in range(len(referent)):
                reject(equal, corrupt(referent, j), captured)
            controls['referent_byte_flips'] += len(referent)
            destinations.add((va, len(referent)))
        if kind != 'tls':
            check_referents(node, src['fields'], layout, a)
            # Challenge the pointed-to contents with other genuine sections,
            # including any whose unrelocated bytes are indistinguishable.
            for other, candidate in sources['sources'].items():
                if other == key or other == 'tls' or candidate['size'] != size:
                    continue
                lo = candidate['source_offset']
                if blob[lo:lo+size] == raw:
                    reject(check_referents, node, candidate['fields'], layout, a)
                    controls['raw_identical_wrong_probe'] += 1
        if len(relocations) > 1:
            first, second = list(expected)[:2]
            swapped = expected.copy()
            swapped[first], swapped[second] = swapped[second], swapped[first]
            reject(match_body, raw, target, swapped, layout)
            controls['slot_swap'] += 1
        if kind != 'tls':
            check(byte_progress.compare_data(raw, target, relocations, layout, a)['raw_equal'],
                  'registered data mismatch')
            row['catalogue'] = 'eligible'
        else:
            try:
                byte_progress.compare_data(raw, target, relocations, layout, a)
            except ValueError as exc:
                check(str(exc) == 'No comparable non-relocation data bytes', 'unexpected data rule')
                row['catalogue'] = str(exc)
            else:
                raise ValueError('review eligibility after data policy change')
        if verbose:
            print(f'{a:#x} {size:3} B raw equal, {len(layout):2} slots, {label}, use {use["site"]}')
        rows.append(row)
    check(all(int(left['address'], 16)+left['size'] <= int(right['address'], 16)
              for left, right in zip(rows, rows[1:])), 'overlapping objects')
    eligible = [r for r in rows if r['catalogue'] == 'eligible']
    check({s for s in starts if not any(int(r['address'], 16) <= s < int(r['address'], 16)+r['size']
                                        for r in eligible)} == set(TLS), 'uncovered set')
    totals = dict(objects=len(rows), raw_equal_bytes=sum(r['size'] for r in rows),
                  slots=sum(len(r['relocations']) for r in rows), rodata_extents=len(destinations),
                  rodata_distinct_bytes=sum(n for _, n in destinations),
                  eligible_objects=len(eligible), eligible_bytes=sum(r['size'] for r in eligible),
                  eligible_slots=sum(len(r['relocations']) for r in eligible),
                  eligible_starts=len(starts)-len(TLS), witness_starts=len(starts),
                  fn_once_raw_equal=sum(r['tls']['raw_callback_equal'] for r in rows if 'tls' in r),
                  fn_once_after_placement=60*len(TLS), local_key_after_placement=45*len(TLS))
    return dict(target_sha256=SHA, probe_sha256=sha(blob), cases_sha256=sha((HERE / 'cases.py').read_bytes()),
                users_sha256=sha((HERE / 'users.tsv').read_bytes()), totals=totals,
                rejected=dict(controls), compiler=sources, records=rows)


BASIS = {
    'fields': 'unknown_field slice argument and count at reviewed visitor call, matching Rust FIELDS section',
    'variants': 'unknown_variant slice argument and count at reviewed visitor call, matching Rust VARIANTS section',
    'length': 'invalid_length call with Expected vtable for str reference and matching 16-byte Rust section',
    'index': 'Expected data paired with 16-byte str reference vtable and Rust derived field error',
    'map': 'two 16-byte loads from one 32-byte Rust HashMap empty table section',
}


def make_shard(doc):
    result = []
    for index, row in enumerate(doc['records']):
        if row['catalogue'] != 'eligible':
            continue
        key = row['probe']
        owner, label, kind = PROBES[key]
        size, address = row['size'], int(row['address'], 16)
        origin = 'HashMap::new' if kind == 'map' else 'derived Deserialize of ' + label
        entry = dict(id=f'node115-ob-ptr-{address:x}', target='node115', component=owner,
                     label=f'{label} ({kind}, {address:#x})', section='.data.rel.ro',
                     address=address, size=size, target_body_sha256=row['target_body_sha256'],
                     source=dict(path=REL+'/probe.bin', encoding='binary', offset=row['source_offset'],
                                 length=size, body_sha256=row['source_body_sha256']),
                     source_kind=f'Rust 1.95.0 {origin}, RELA addends observed on #115, referents checked',
                     boundary_basis=BASIS[kind], evidence=REL+'/records.json',
                     relocations=dict(path=REL+'/records.json', pointer=['records', index, 'relocations']))
        if kind in DEPENDENCY:
            entry['dependency'] = DEPENDENCY[kind]
        result.append(entry)
    return dict(schema_version=1, windows=[], data_windows=result)


def registry_check(doc):
    registry = json.loads((ROOT / 'research/data-windows.json').read_bytes())
    selected = {a for a, _, _ in CASES} | INTERIORS
    with (HERE.parent / 'RE-006-i3915-orderbook-data-inventory/data.tsv').open() as stream:
        addresses = {int(r['address'], 16) for r in csv.DictReader(stream, delimiter='\t')
                     if r['kind'] == 'pointer-table'}
    spans = []
    for path in [None, *registry['shards']]:
        if path == SHARD:
            continue
        shard = registry if path is None else json.loads((ROOT / path).read_bytes())
        for w in shard.get('data_windows', []):
            if w['target'] == 'node115':
                spans.append((w['address'], w['address']+w['size']))
    for r in doc['records']:
        a = int(r['address'], 16)
        check(not any(lo < a+r['size'] and a < hi for lo, hi in spans), f'overlap at {a:#x}')
    uncovered = {a for a in addresses if not any(lo <= a < hi for lo, hi in spans)}
    print('Live inventory excluding this shard:', len(addresses), 'addresses,', len(uncovered),
          'open,', len(uncovered & selected), 'in this study,', len(uncovered - selected), 'outside')
    remaining = uncovered - (selected - set(TLS))
    print('Live inventory including eligible rows:', len(addresses - remaining),
          'covered. Unregistered:', sorted(hex(a) for a in remaining))



# Path dependencies change the Cargo package hash, even with the same sources.
# Keep exact whole-object digests in the saved record and the replay log. Only
# these compiler-assigned name fragments can vary for the two Cargo units.
SALT = re.compile(r'(?<=\.Lanon\.)[0-9a-f]{32}(?=\.[0-9]+$)|(?<=17h)[0-9a-f]{16}(?=E$)')


def build_layout(raw):
    doc = deepcopy(raw)
    salts = {'state.o': {}, 'wire.o': {}}
    for _, item in sorted(doc['sources'].items()):
        unit = item['unit']
        if unit not in salts:
            continue
        names = salts[unit]

        def substitute(match):
            # Numbered tokens preserve sharing, distinctness and all section
            # ordinals. Never rewrite object data, text or relocation fields.
            value = match.group()
            return names.setdefault(value, f'<{len(value)}:{len(names)}>')

        for tag in ('entry', 'other_entry', 'section', 'pc32_section'):
            if tag in item:
                item[tag] = SALT.sub(substitute, item[tag])
        for field in item['fields']:
            field['source_section'] = SALT.sub(substitute, field['source_section'])
    for unit in salts:
        check(re.fullmatch('[0-9a-f]{64}', doc['objects'].pop(unit)), 'build digest')
    return doc, salts


def compare_builds(left, right):
    a, old = build_layout(left)
    b, new = build_layout(right)
    check(a == b, 'compiler probe sections, references or contents differ')
    for unit in old:
        check((old[unit] == new[unit]) == (left['objects'][unit] == right['objects'][unit]),
              f'{unit} changed without corresponding compiler ID change')
    return {unit: len(old[unit]) for unit in old if old[unit] != new[unit]}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--objects', nargs=2, type=Path, metavar=('A', 'B'))
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    print('RE-006 #3915 Linux x86-64 node #115', SHA)
    if args.write:
        check(args.objects, '--write requires both object sets')
        saved = None
    else:
        saved = byte_progress.loads_evidence((HERE / 'records.json').read_bytes())
    with (HERE / 'users.tsv').open() as stream:
        refs = list(csv.DictReader(stream, delimiter='\t'))
    node = Node()
    if args.objects:
        first = None
        for idx, directory in enumerate(args.objects, start=1):
            blob, compiled = extract(directory)
            print('build', idx, 'raw SHA-256', compiled['objects'])
            # Use each build's own unmodified compiler data for all target
            # checks before comparing its metadata with the saved snapshot.
            current = compare(node, compiled, blob, refs, verbose=idx == 1)
            if first is None:
                first = current
            else:
                if args.write:
                    equal(first, current)  # only publish a byte-stable pair
                compare_builds(first['compiler'], compiled)
            reference = saved if saved is not None else first
            changed = compare_builds(reference['compiler'], compiled)
            equal({k: v for k, v in current.items() if k != 'compiler'},
                  {k: v for k, v in reference.items() if k != 'compiler'})
            print('build', idx, 'verified target records', len(current['records']),
                  'compiler ID sets differing from reference', changed)
        result = saved if saved is not None else first
    else:
        blob = (HERE / 'probe.bin').read_bytes()
        result = compare(node, saved['compiler'], blob, refs)
    check(sha(blob) == result['compiler']['blob_sha256'], 'blob hash')
    print('totals', result['totals'])
    print('corruption rejected', result['rejected'])
    registry_check(result)
    shard = make_shard(result)
    for group in sorted({w.get('dependency', w['component']) for w in shard['data_windows']}):
        selected = [w for w in shard['data_windows'] if w.get('dependency', w['component']) == group]
        print(group, len(selected), 'objects,', sum(w['size'] for w in selected), 'B')
    files = {HERE / 'probe.bin': blob,
             HERE / 'records.json': (json.dumps(result, indent=2, sort_keys=True) + '\n').encode(),
             ROOT / SHARD: (json.dumps(shard, indent=2, sort_keys=True) + '\n').encode()}
    for path, body in files.items():
        if args.write:
            path.write_bytes(body)
        equal(path.read_bytes(), body)
        print(sha(body), path.relative_to(ROOT))


if __name__ == '__main__':
    main()
