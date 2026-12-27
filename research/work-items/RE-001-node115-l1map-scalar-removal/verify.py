"""RE-001 #3906. Classify two scalar L1Map removal paths on node #115."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

EXPECTED_OFFLINE_LOG_SHA256 = '3d8403caded08944d731acb935ffef6ff7ac4569f349609c68499b5d75959f21'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'

EXPECTED_BUILD_SH_EXACT = ['#!/usr/bin/env bash', 'set -euo pipefail', 'p=$(dirname "$0")', 'out=${1:?supply a new directory below work}', 'test ! -e "$out"', 'export CARGO_TARGET_DIR="$out/deps"', 'CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline --release -j2 \\', '    --manifest-path src/node115-base/Cargo.toml', 'cargo +1.95.0 build --locked --offline --release -j2 \\', '    --manifest-path "$p/../RE-001-node115-foundation-l1map-exchange/Cargo.toml"', 'd="$CARGO_TARGET_DIR/release/deps"', 'base=("$d"/libnode115_base-*.rlib)', 'alloc=("$d"/libtikv_jemallocator-*.rlib)', 'test "${#base[@]}" = 1 && test "${#alloc[@]}" = 1 || exit 1', 'args=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Clto=thin', '      -L "dependency=$d" --extern "node115_base=${base[0]}" --extern "tikv_jemallocator=${alloc[0]}")', 'rustc +1.95.0 -Vv', 'for layout in scalar peer; do', '    for n in 4 8 16; do', '        mkdir -p "$out/$layout/$n"', '        rustc +1.95.0 --crate-name rmprobe "${args[@]}" -Ccodegen-units="$n" -Csave-temps \\', '            --cfg "$layout" --out-dir "$out/$layout/$n" "$p/probe.rs"', '    done', 'done', 'rustc +1.95.0 --test "${args[@]}" -Ccodegen-units=8 -o "$out/check" "$p/cases.rs"', '"$out/check" --test-threads=1']

def build_sh_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BUILD_SH_EXACT else 'build.sh'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
    raise AssertionError('offline.log exact mismatch')
if build_sh_exact_mismatch(open(_exact_dir / 'build.sh').read().splitlines()):
    raise AssertionError('build.sh exact mismatch')


B = runpy.run_path(str(WORK / 'RE-001-node115-foundation-map-call-bindings/verify.py'))['Build']
U = runpy.run_path(str(WORK / 'RE-001-node115-worker-span-cleanup/verify.py'))
M = runpy.run_path(str(WORK / 'RE-001-node115-l1map-replacements/verify.py'))
read, relative = M['read'], M['relative']
SCALAR, PEER = 0x4ddd300, 0x4ddda90
LAYOUTS = {'scalar': SCALAR, 'peer': PEER}
LENGTH = 613
OFFSETS = (36, 177, 327, 455, 557, 609)
MARKERS = ('6remove17h', '16binary_search_by', '9from_iter', '10dying_next', '9wrap_copy', '_Unwind_Resume')
EDGES = {
    SCALAR: (0x51d6730, 0x57f47c0, 0x5b86cf0, 0x51db960, 0x580cf10, 0x63f0a50),
    PEER:   (0x51d6f00, 0x57f47c0, 0x5ba66c0, 0x51db960, 0x580cf10, 0x63f0a50),
}


SEARCH = re.compile(r'_ZN5alloc11collections9vec_deque21VecDeque\$LT\$T\$C\$A\$GT\$'
                    r'16binary_search_by17h[0-9a-f]{16}E')


def search_section(owner, row, saved):
    """Bind the recorded section role to one of two proven aliases in the fresh object."""
    section, called = row['section'], row['symbol']
    # Build.functions includes only offset-zero FUNCs covering the complete section.
    names = [name for name, sec, offset in owner.symbols
             if sec == section and offset == 0 and name in owner.functions]
    code = bytes.fromhex(row['code'])
    require(len(names) == len(set(names)) == 2 and called in names
            and section in ('.text.' + name for name in names)
            and len(code) == 289 and not row['relocations']
            and all(SEARCH.fullmatch(name) and owner.functions[name] == (code, []) for name in names),
            'unproven search aliases')
    other, = [name for name in names if name != called]
    # The ELF section can follow either alias. Match called to called and
    # alternate to alternate without merging their hashes or rewriting any edge.
    label = called if saved['section'] == '.text.' + saved['symbol'] else other
    if section != '.text.' + label:
        print('Search section alias', section, 'compared as', label)
    return '.text.' + label


def extract(directory, reference=None):
    """Follow the root's actual post-ThinLTO object references within each build."""
    result = {}
    for units in (4, 8, 16):
        objects = {}
        for path in sorted((directory / str(units)).glob('rmprobe.rmprobe.*rcgu.o')):
            obj = B(path.read_bytes())
            for name in obj.functions:
                objects.setdefault(name, []).append(obj)
        root, = [s for s in objects if s.startswith('_ZN12node115_base6l1_map18L1Map')
                 and '6remove17h' in s]

        def function(name):
            owner, = objects[name]
            body, fields = owner.functions[name]
            # Some search symbols alias a section named after a different instantiation.
            (section, start), = [(sec, off) for sym, sec, off in owner.symbols
                                 if sym == name and sec.startswith('.text.')]
            require(start == 0, 'symbol offset')
            require(body == owner.data[section], 'partial section')
            rels = [dict(offset=p, kind=k, addend=d, symbol=s)
                    for p, k, d, (s, _, _) in owner.operands(section)]
            require(fields == [{k: r[k] for k in ('offset', 'kind', 'addend')} for r in rels],
                    'function versus section relocations')
            return dict(symbol=name, section=section, code=body.hex(), relocations=rels)

        row = result[str(units)] = function(root)
        if units == 8:
            owner, = objects[root]
            section = '.text.' + root
            cleanup = '.gcc_except_table.' + root
            require(not list(owner.operands(cleanup)), 'LSDA fixups')
            row.update(U['compiler_frame'](owner, section, cleanup, LENGTH))
            row['lsda'] = owner.data[cleanup].hex()
            row['children'] = [function(r['symbol'].removeprefix('.text.'))
                               for r in row['relocations'][:-1]]
            if reference is not None:
                search = row['children'][1]
                owner, = objects[search['symbol']]
                search['section'] = search_section(owner, search, reference['8']['children'][1])
    return result


def profiles(rows):
    results = {}
    for key, expected in (('4', 889), ('8', LENGTH), ('16', 750)):
        row = rows[key]
        code = bytes.fromhex(row['code'])
        require(len(code) == expected and 'L1Map' in row['symbol'] and '6remove17h' in row['symbol'],
                'profile or root identity')
        results[key] = dict(symbol=row['symbol'], size=len(code), sha256=digest(code),
                            same_extent=len(code) == LENGTH)
    require(len({r['symbol'] for r in results.values()}) == 1, 'inconsistent instantiation')
    return results


def cohort(im, code, fields):
    """Retain both hits and all equal-extent counterexamples in .text."""
    text = im.named['.text']
    rows = []
    for a in im.starts:
        if (im.fde_ends[a] - a != LENGTH or
                not text['address'] <= a <= text['address'] + text['size'] - LENGTH):
            continue
        comparison = compare(code, read(im, a, LENGTH), fields)
        diffs = comparison['non_relocation_difference_offsets']
        rows.append(dict(start=a, raw_equal=comparison['raw_equal_bytes'],
                         outside_field_differences=len(diffs), first=diffs[0] if diffs else None))
    require(len(rows) == 35 and [r['start'] for r in rows if not r['outside_field_differences']]
            == [SCALAR, PEER], 'equal-extent inventory')
    return rows


def edges(a, code, target, fields):
    require(len(target) == len(code) == LENGTH and len(fields) == len(OFFSETS), 'root extent')
    for r, p, marker in zip(fields, OFFSETS, MARKERS, strict=True):
        require((r['offset'], r['kind'], r['addend']) == (p, 4, -4)
                and code[p-1:p+4] == b'\xe8' + bytes(4) and marker in r['symbol'],
                'compiler call field')
    result = M['compare_unplaced'](a, code, target, fields)
    calls = [relative(target, a, p) for p in OFFSETS]
    require(tuple(calls) == EDGES[a], 'wrong removal helper')
    require(result['raw_equal_bytes'] == 594 and result['non_relocation_bytes'] == 589, 'root totals')
    return result, calls


def child(im, dst, row, ref):
    code = bytes.fromhex(row['code'])
    require(im.exact_fde(dst) == (dst, dst + len(code)), 'helper extent')
    target = read(im, dst, len(code))
    rel = row['relocations']
    result = compare(code, target, rel)
    if dst == 0x51db960:
        # The current build disagrees even on instruction bytes. Preserve the miss.
        require(not result['relocation_qualified'] and result['raw_equal_bytes'] == 145,
                'iterator discrepancy changed')
    else:
        require(result['relocation_qualified'] and digest(code) == ref['source_sha256'],
                'other compiler body')
        require(M['destinations'](im, M['imports'](im), dst, target, rel) == ref['destinations'],
                'child field binding')
    return dict(address=dst, symbol=row['symbol'], size=len(code), source_sha256=digest(code),
                target_sha256=digest(target), comparison=result)


def peer_caller(im, code):
    """A zero tag on a row removes its key. A nonzero tag inserts on the same map."""
    a = 0x55a6f90
    require(im.exact_fde(a) == (a, 0x55a72d2) and len(code) == 0x342, 'update extent')
    for va, pattern in (
            (0x55a7090, '488d742468 e8'),
            (0x55a7116, '4c8b20 4c89e0 48ba4b598638d6c56d34 48f7e2 4889d3 '
                        '4c89642468 48c1eb0b 4c39f3 0f83'),
            (0x55a713e, '4c8b29 488b6908'),
            (0x55a7156, '4869c310050000 4c01f8 48b90000000000000080 48398878030000 0f84'),
            (0x55a7177, '488bb8a0040000 4883c730 4d85ed 0f84'),
            (0x55a718b, '4c89e6 4889ea e8')):
        require(code.startswith(bytes.fromhex(pattern), va-a), f'update instruction {va:#x}')
    links = []
    for p, dest in ((0x55a7096, PEER), (0x55a713a, 0x55a7275), (0x55a7173, 0x55a709a),
                    (0x55a7187, 0x55a7090), (0x55a7192, 0x4dd5560)):
        require(relative(code, a, p-a) == dest, f'update branch {p:#x}')
        links.append(dict(field=p, destination=dest))
    # The multiply-high and shift yield floor(key / 10000). Even for u64::MAX
    # the extra numerator is strictly below one unit of 1/10000.
    factor, = struct.unpack_from('<Q', code, 0x55a711e-a)
    excess = factor * 10000 - (1 << 75)
    require(0 <= excess < (1 << 11), 'inexact unsigned division')
    insert = 0x4dd5560
    body = read(im, insert, 1085)
    require(im.exact_fde(insert) == (insert, insert + len(body)) and body[0xc8] == 0xe8
            and relative(body, insert, 0xc9) == EDGES[PEER][2], 'shared collection helper')
    require(digest(body) == 'efe14ecca8d7d72430c4c2b43728751fd6db350f2beede786c62be56177e4e39',
            'sibling insert')
    return dict(address=a, sha256=digest(code), edges=links, insert_sha256=digest(body),
                divisor=10000, multiplier=factor, excess=excess)


def callers(im):
    sites = []
    for start, end, call in ((0x538cd30, 0x5397b4d, 0x5394e78),
                             (0x5397b50, 0x53a296d, 0x539fc98)):
        require(im.exact_fde(start) == (start, end), 'additional caller extent')
        part = read(im, call-11, 24)
        require(part.startswith(bytes.fromhex('488db42440020000 4c89ff e8'))
                and relative(part, call-11, 12) == PEER
                and part[16:] == bytes.fromhex('488bb42430010000'), 'additional removal call')
        sites.append(dict(start=start, end=end, call=call, destination=PEER))
    return dict(margin=M['caller'](im, read(im, M['CALLER'], 4960)),
                update=peer_caller(im, read(im, 0x55a6f90, 0x342)), others=sites)

def unwind(im, row, frame, cie, base, slot):
    info = U['check_frame'](im, frame['entry'], row, frame, cie, base, slot)
    require([(s['start_offset'], s['byte_length'], int(s['landing_pad'], 16), s['action'])
             for s in info['call_sites']] == [(0, 448, 0, 0), (448, 11, 582, 0), (459, 154, 0, 0)],
            'iterator cleanup sites')
    info.update(fde_size=len(bytes.fromhex(row['fde'])), cie_size=len(bytes.fromhex(row['cie'])),
                lsda_size=len(bytes.fromhex(row['lsda'])))
    return info


def measure(im, compiler):
    references = {r['address']: r for r in M['helpers'](im)}
    eh, base = U['section'](im, '.eh_frame')
    cies, frames = U['walk_eh_frame'](eh, base)
    slot = U['personality_slot'](im)
    results = []
    bodies = bytearray()
    for mode, a in LAYOUTS.items():
        builds = compiler[mode]
        sizes = profiles(builds)
        row = builds['8']
        code = bytes.fromhex(row['code'])
        fields = row['relocations']
        require(im.exact_fde(a) == (a, a+LENGTH), 'FDE extent')
        target = read(im, a, LENGTH)
        if a == SCALAR:
            M['removal'](im, target)  # Also checks the dynamic _Unwind_Resume import.
        result, calls = edges(a, code, target, fields)
        # Both variants use the same layouts and second-level destinations.
        # Follow the local compiler edges first. The archived objects serve as
        # separate witnesses only, especially for the discordant iterator.
        children = []
        for field, addr, fn, ref in zip(fields[:-1], calls[:-1], row['children'],
                                        EDGES[SCALAR][:-1], strict=True):
            require(fn['symbol'] == field['symbol'].removeprefix('.text.'), 'child symbol')
            children.append(child(im, addr, fn, references[ref]))
        frame, = [f for f in frames if f['entry'] == a]
        cleanup = unwind(im, row, frame, cies[frame['cie_record_offset']], base, slot)
        results.append(dict(layout=mode, start=a, end=a+LENGTH, symbol=row['symbol'],
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(target), profiles=sizes, relocations=fields,
                            comparison=result, destinations=calls, children=children, unwind=cleanup))
        bodies.extend(code)
    first, second = results
    require(first['symbol'] != second['symbol'] and
            first['source_body_sha256'] == second['source_body_sha256'], 'two compiler roots')
    require([i for i, (x, y) in enumerate(zip(first['destinations'], second['destinations'], strict=True))
             if x != y] == [0, 2], 'tree and collection split')
    report = dict(target_sha256=SHA256, records=results, callers=callers(im),
                  cohort=cohort(im, bodies[:LENGTH], first['relocations']),
                  totals=summarize([r['comparison'] for r in results]))
    return bytes(bodies), report


def check_symbols(fresh, saved):
    """Compare extracted objects across source roots after resolving local aliases."""
    # Only two legacy Rust suffixes and two kinds of ThinLTO promotion
    # names varied in the alternate-root replay. No instruction/data masks.
    pattern = re.compile(
        r'((?:18L1Map\$LT\$K\$C\$V\$GT\$6remove|16binary_search_by)17h)([a-f0-9]{16})(?=E")|'
        r'((?:10dying_next|9wrap_copy)17h[a-f0-9]{16}E\.llvm\.)([0-9]+)(?=")'
    )
    # Disallow BTreeMap::remove and VecDeque::remove renames. The only
    # path-dependent remove instance is the one defined in node115_base.
    identifiers = []

    def fingerprint(report):
        names = []

        def record(m):
            stem = m[1] or m[3]
            names.append(m[2] or m[4])
            return stem + '<id>'

        body = pattern.sub(record, json.dumps(report))
        identifiers.append(names)
        return body

    require(fingerprint(saved) == fingerprint(fresh), 'compiler export differs')
    pairs = set(zip(*identifiers, strict=True))
    require(len(pairs) == len(set(identifiers[0])) == len(set(identifiers[1])) == 15
            and all(k == v or v not in identifiers[0] for k, v in pairs),
            'non-bijective compiler names')
    return {k: v for k, v in sorted(pairs) if k != v}


def run(objects=None, emit=False):
    require(objects is not None or not emit, 'fresh objects required for emission')
    source = HERE / 'compiler.json'
    if objects is not None:
        saved = None if emit else json.loads(source.read_bytes())
        compiler = {m: extract(objects / m, saved[m] if saved else None) for m in LAYOUTS}
        if not emit:
            mapping = check_symbols(compiler, saved)
            if mapping:
                print('Checkout-dependent local identifiers', mapping)
            compiler = saved
    else:
        compiler = json.loads(source.read_bytes())
    bodies, report = measure(load_image(), compiler)
    for path, content in ((source, compiler), (HERE / 'bodies.bin', bodies), (HERE / 'records.json', report)):
        if not isinstance(content, bytes):
            content = (json.dumps(content, indent=2) + '\n').encode()
        if emit:
            path.write_bytes(content)
        else:
            require(content == path.read_bytes(), f'replay differs in {path.name}')
    print('Node 115', SHA256)
    print('Equal-length .text FDEs', len(report['cohort']))
    for r in report['records']:
        print(hex(r['start']), r['symbol'], 'CGU sizes', [p['size'] for p in r['profiles'].values()])
        print('Destinations', [hex(a) for a in r['destinations']])
        print('Helpers (address, bytes, raw equal, differing outside fields)')
        for c in r['children']:
            x = c['comparison']
            print(hex(c['address']), c['size'], x['raw_equal_bytes'], len(x['non_relocation_difference_offsets']))
        u = r['unwind']
        print('FDE, CIE, LSDA', [(hex(u[s+'_va']), u[s+'_size']) for s in ('fde', 'cie', 'lsda')])
    print('Removal roots', report['totals'])
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--objects', type=Path)
    p.add_argument('--emit', action='store_true')
    args = p.parse_args()
    run(args.objects, args.emit)
