"""Bind the integrated map entry instantiations and their direct helper operands to #115."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-002-node115-std-census')]

from bole_rate115 import SHA256, load_image
from byte_progress import compare, require
from census import object_functions
from elf_index import sections

PREVIOUS = HERE.parent / 'RE-001-node115-foundation-l1-map-byte-matches/records.json'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def relocation_fields(rows):
    return [dict(offset=offset, kind=kind, addend=addend) for offset, kind, addend in rows]


class Build:
    """Index symbols and their referents in the one compiler-produced ET_REL object."""
    def __init__(self, obj):
        secs = sections(obj)
        self.data = {s['name']: obj[s['offset']:s['offset'] + s['size']] for s in secs}
        names = self.data['.strtab']
        self.symbols = []
        for idx, _, _, sec, value, _ in struct.iter_unpack('<IBBHQQ', self.data['.symtab']):
            name = names[idx:names.index(0, idx)].decode()
            section = secs[sec]['name'] if 0 < sec < len(secs) else ''
            self.symbols.append((name or section, section, value))
        self.functions = {}
        self.entries = defaultdict(list)
        for symbols, body, rels in object_functions(obj):
            fields = relocation_fields(rels)
            for sym in symbols:
                self.functions[sym] = body, fields
                if sym.startswith('_ZN12node115_base6l1_map'):
                    self.entries[len(body)].append(sym)

    def operands(self, section):
        for pos, info, addend in struct.iter_unpack('<QQq', self.data.get('.rela' + section, b'')):
            yield pos, info & 0xffffffff, addend, self.symbols[info >> 32]

    def layout_roots(self):
        """Associate each specialization with every function pointer referring to its section."""
        pointers = defaultdict(set)
        for name, section, value in self.symbols:
            match = re.fullmatch(r'_ZN5roots(\d+)(i_k.+)17h[0-9a-f]+E', name)
            if match is None:
                continue
            length = int(match[1])
            layout, method = match[2][:length], match[2][length:]
            method = re.fullmatch(r'\d+([A-Z_]+)', method)[1]
            (offset, kind, addend, (_, target_section, _)), = self.operands(section)
            require((offset, kind, addend) == (value, 1, 0), 'layout pointer relocation')
            pointers[target_section].add(f'{layout}::{method}')
        return {name: sorted(pointers[section]) for name, section, _ in self.symbols if section in pointers}


def inspect_operands(image, build, name, start, body):
    rows = []
    for offset, kind, addend, (label, section, value) in build.operands('.text.' + name):
        require(addend == -4, 'unexpected relative addend')
        dest = start + offset + 4 + struct.unpack_from('<i', body, offset)[0]
        row = dict(offset=offset, kind=kind, destination=hex(dest))
        if kind == 4 and label == '_Unwind_Resume':
            bucket = HERE.parent / 'RE-001-node115-foundation-bucket-timestamp/verify.py'
            require(runpy.run_path(str(bucket))['plt_import'](image, dest) == label, 'unwind import')
            row['import'] = label
        elif kind == 9 and '16panic_in_cleanup' in label:
            require(image.relative().get(dest) == 0x1680cab, 'cleanup handler')
            row['panic_in_cleanup'] = hex(image.relative()[dest])
        elif kind == 4:
            own, masks = build.functions[section.removeprefix('.text.')]
            _, end = image.exact_fde(dest)
            target = image.blob[image.offset(dest):image.offset(dest) + end - dest]
            row.update(source_helper=label.split('17h')[0], source_size=len(own), target_size=len(target),
                       source_hash=sha(own), target_hash=sha(target))
            if len(own) == len(target):
                res = compare(own, target, masks)
                row.update(relocation_qualified=res['relocation_qualified'], raw_equal_bytes=res['raw_equal_bytes'],
                           non_relocation_difference_offsets=res['non_relocation_difference_offsets'])
        elif kind == 9:
            require('6option13expect_failed' in label and image.relative().get(dest) == 0x1680bd0,
                    'expect_failed binding')
            row['expect_failed'] = hex(image.relative()[dest])
        elif kind == 2 and section.startswith('.rodata'):
            # Both literals are 20 bytes. The mov esi,20 argument is inside the compared parent.
            literal = build.data[section][value:value + 20]
            require(literal in (b'Out of bounds access', b'occupied entry index'), 'unexpected expect message')
            require(literal == image.blob[image.offset(dest):image.offset(dest) + 20], 'expect message mismatch')
            row['literal'] = literal.decode()
        elif kind == 2 and section.startswith('.data.rel.ro'):
            native_path, line, column = image.location(dest, image.relative())
            require(native_path == 'base/src/l1_map/entry.rs', 'target Location path')
            loc_len, own_line, own_col = struct.unpack_from('<QII', build.data[section], value + 8)
            path_ref, = [r for r in build.operands(section) if r[0] == value]
            _, loc_type, path_addend, (_, path_sec, path_offset) = path_ref
            require(loc_type == 1, 'expected absolute path relocation')
            begin = path_offset + path_addend
            own_path = build.data[path_sec][begin:begin + loc_len].decode()
            require(own_path.endswith('src/l1_map.rs'), 'source Location path')
            row.update(target_location=f'{native_path}:{line}:{column}', source_location=f'l1_map.rs:{own_line}:{own_col}')
        else:
            raise ValueError(f'unexpected object relocation {kind} {section}')
        rows.append(row)
    return rows


def verify(image, build, wave20=False):
    census = HERE.parent / 'RE-012-node115-wave20-fp-base-node-forks-census/windows.json'
    prior = json.loads((census if wave20 else PREVIOUS).read_bytes())
    require(prior['target']['sha256'] == SHA256, 'wrong comparison baseline')
    results = []
    pointers = build.layout_roots()
    if wave20:
        for name, refs in pointers.items():
            if name in build.functions and any(ref.endswith('::BORROWED') for ref in refs):
                require(name.startswith('_ZN5roots15borrowed_insert'), 'unexpected borrowed caller')
                build.entries[len(build.functions[name][0])].append(name)
        require(len(prior['records']) == len(prior['windows']) == 57, 'wave 20 extent count')
    for index, old in enumerate(prior['windows']):
        start, end = image.exact_fde(old['start'])
        target = image.blob[image.offset(start):image.offset(start) + end - start]
        require(end == old['end'] and sha(target) == old['target_body_sha256'], 'old extent or body changed')
        if wave20:
            record = prior['records'][index]
            require(record['start'] == start and record['end'] == end, 'census record association')
            expected = record['location_proof']
        else:
            expected = old['locations']
        candidates = []
        for name in sorted(build.entries[len(target)]):
            if name not in pointers:
                continue
            own, masks = build.functions[name]
            metrics = compare(own, target, masks)
            if metrics['relocation_qualified']:
                bindings = inspect_operands(image, build, name, start, target)
                locations = [r['target_location'] for r in bindings if 'target_location' in r]
                # Wave 20 reported unique sites. Preserve order and multiplicity in the replay.
                require((sorted(set(locations)) if wave20 else locations) == expected,
                        'Location differs from baseline')
                candidates.append(dict(symbol=name, layout_roots=pointers[name], source_hash=sha(own), raw_equal_bytes=metrics['raw_equal_bytes'],
                                       raw_difference_offsets=metrics['raw_difference_offsets'], bindings=bindings))
        results.append(dict(start=hex(start), size=len(target), target_hash=sha(target), candidates=candidates))
    return results


def check_controls(image, build, rows):
    row = next(r for r in rows if r['candidates'])
    start = int(row['start'], 16)
    offset = image.offset(start)
    target = image.blob[offset:offset + row['size']]
    witness = row['candidates'][0]
    name = witness['symbol']
    own, masks = build.functions[name]
    changed = bytearray(target)
    changed[0] ^= 1
    require(not compare(own, changed, masks)['relocation_qualified'], 'accepted changed entry opcode')
    for binding in witness['bindings']:
        if 'literal' in binding:
            other_literal = {'Out of bounds access': 0x5ee173, 'occupied entry index': 0x5ee15f}
            dest, message = other_literal[binding['literal']], 'expect message mismatch'
        elif 'expect_failed' in binding:
            dest, message = int(binding['destination'], 16) + 1, 'expect_failed binding'
        else:
            continue
        changed = bytearray(target)
        pos = binding['offset']
        struct.pack_into('<i', changed, pos, dest - (start + pos + 4))
        require(compare(own, changed, masks)['relocation_qualified'], 'control outside relocation')
        try:
            inspect_operands(image, build, name, start, changed)
        except ValueError as err:
            require(str(err) == message, 'unexpected control failure')
        else:
            raise ValueError('accepted redirected operand')
    print('Rejected changed opcode, same-length message substitution and redirected panic slot.')


EXPECTED_ROOTS_RS_EXACT = ['//! Force the integrated methods into addressable FUNC sections for the 24 retained layouts.', '//! These function pointers are build roots only.', '#![allow(dead_code)]', '', '#[path = "../RE-001-node115-foundation-l1-map-byte-matches/lib.rs"]', 'mod layouts;', 'use layouts::*;', 'use node115_base::l1_map::{Entry, OccupiedEntry};', 'use std::collections::btree_map;', '', 'macro_rules! inst {', '    ($module:ident, $key:ty, $value:ty) => {', '        pub mod $module {', '            use super::*;', '', "            type Occupied = OccupiedEntry<'static, $key, $value>;", "            type Either = Entry<'static, $key, $value>;", "            type Tree = btree_map::OccupiedEntry<'static, $key, $value>;", '', '            pub static GET: fn(&Occupied) -> &$value = Occupied::get;', '            pub static GET_MUT: fn(&mut Occupied) -> &mut $value = Occupied::get_mut;', '            pub static REMOVE: fn(Occupied) -> ($key, $value) = Occupied::remove_entry;', '            pub static TREE_REMOVE: fn(Tree) -> ($key, $value) = Tree::remove_entry;', "            pub static DEFAULT: fn(Either) -> &'static mut $value = Either::or_default;", "            pub static INSERT: fn(Either, $value) -> &'static mut $value = Either::or_insert;", '        }', '    };', '}', '', 'inst!(i_k4_v8, K4, V8);', 'inst!(i_k4_vvec, K4, VVec);', 'inst!(i_k8_v8, K8, V8);', 'inst!(i_k8_v12, K8, V12);', 'inst!(i_k8_v24, K8, V24);', 'inst!(i_k8_v32, K8, V32);', 'inst!(i_k8_v48, K8, V48);', 'inst!(i_k8_v112, K8, V112);', 'inst!(i_k8_v160, K8, V160);', 'inst!(i_k8_vvec, K8, VVec);', 'inst!(i_k8_vdeque, K8, VDeque);', 'inst!(i_k8_vmap, K8, VMap);', 'inst!(i_k12_vvec, K12, VVec);', 'inst!(i_k16_v8, K16, V8);', 'inst!(i_k20_v8, K20, V8);', 'inst!(i_k20_v12, K20, V12);', 'inst!(i_k20_v32, K20, V32);', 'inst!(i_k20_vvec, K20, VVec);', 'inst!(i_k20_vdeque, K20, VDeque);', 'inst!(i_k20_vmap, K20, VMap);', 'inst!(i_k20_vl1map, K20, VL1Map);', 'inst!(i_k32_v32, K32, V32);', 'inst!(i_k32_v88, K32, V88);', 'inst!(i_k176_v128, K176, V128);']

def roots_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_ROOTS_RS_EXACT else 'roots.rs'

EXPECTED_VALIDATION_TXT_EXACT = ['Matched 17/79 integrated entry windows; candidates per window: {0: 62, 1: 4, 2: 12, 6: 1}', 'Matched 79/79 integrated entry windows; candidates per window: {1: 53, 2: 25, 6: 1}', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', "Direct helper sites with matching target body (across witnesses): {'none': 128, 'all': 4}; 128 distinct destinations", 'Matched 79/79 integrated entry windows; candidates per window: {1: 53, 2: 25, 6: 1}', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', "Direct helper sites with matching target body (across witnesses): {'none': 128, 'all': 4}; 128 distinct destinations", 'd88c2bf50eb1e67370802faef638b9f59e37cd427470b2b116c55db7427aa7dd  work/foundation-map-identity/baseline.o', '432fb9649c4d0cac6148412dec39df52855053ff30cb6edb752b414b55f7d950  work/foundation-bucket-identity/map-a.o', '432fb9649c4d0cac6148412dec39df52855053ff30cb6edb752b414b55f7d950  work/foundation-bucket-identity/map-b.o', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.82s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.20s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 13.93s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.34s', 'Matched 79/79 integrated entry windows; candidates per window: {1: 53, 2: 25, 6: 1}', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', "Direct helper sites with matching target body (across witnesses): {'none': 128, 'all': 4}; 128 distinct destinations", 'Matched 57/57 integrated entry windows; candidates per window: {1: 55, 2: 1, 3: 1}', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', "Direct helper sites with matching target body (across witnesses): {'none': 109, 'all': 1}; 105 distinct destinations", '432fb9649c4d0cac6148412dec39df52855053ff30cb6edb752b414b55f7d950  work/foundation-wave20-integrated/roots-final-c.o', 'e64f66c65734fc6a4a685060c20d95729162d9e76a61efd33b0eeadaddf91c10  work/foundation-wave20-integrated/wave20-final-c.o', 'Matched 79/79 integrated entry windows; candidates per window: {1: 53, 2: 25, 6: 1}', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', "Direct helper sites with matching target body (across witnesses): {'none': 128, 'all': 4}; 128 distinct destinations", 'Matched 57/57 integrated entry windows; candidates per window: {1: 55, 2: 1, 3: 1}', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', "Direct helper sites with matching target body (across witnesses): {'none': 109, 'all': 1}; 105 distinct destinations", '432fb9649c4d0cac6148412dec39df52855053ff30cb6edb752b414b55f7d950  work/foundation-wave20-integrated/roots-final-d.o', 'e64f66c65734fc6a4a685060c20d95729162d9e76a61efd33b0eeadaddf91c10  work/foundation-wave20-integrated/wave20-final-d.o']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if roots_rs_exact_mismatch(open(_exact_dir / 'roots.rs').read().splitlines()):
        raise AssertionError('roots.rs exact mismatch')
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('object', type=Path)
    ap.add_argument('--save', action='store_true')
    ap.add_argument('--summary-only', action='store_true')
    ap.add_argument('--controls', action='store_true')
    ap.add_argument('--wave20', action='store_true')
    args = ap.parse_args()
    image = load_image()
    build = Build(args.object.read_bytes())
    rows = verify(image, build, args.wave20)
    counts = Counter(len(r['candidates']) for r in rows)
    print(f'Matched {len(rows)-counts[0]}/{len(rows)} integrated entry windows; candidates per window: {dict(sorted(counts.items()))}')
    if args.summary_only:
        return
    require(counts[0] == 0, 'entry window missing')
    if args.controls:
        check_controls(image, build, rows)
    # A call counts once. Report ambiguity across all matching layout witnesses.
    calls = Counter()
    unique_targets = set()
    for r in rows:
        for i, b in enumerate(r['candidates'][0]['bindings']):
            if 'source_helper' in b:
                results = [c['bindings'][i].get('relocation_qualified', False) for c in r['candidates']]
                calls['all' if all(results) else 'some' if any(results) else 'none'] += 1
                unique_targets.add(b['destination'])
    print(f'Direct helper sites with matching target body (across witnesses): {dict(calls)}; {len(unique_targets)} distinct destinations')
    content = json.dumps(dict(target_sha256=SHA256, windows=rows), indent=2) + '\n'
    path = HERE / ('wave20.json' if args.wave20 else 'bindings.json')
    if args.save:
        path.write_text(content)
    else:
        require(path.read_text() == content, 'binding records differ')


if __name__ == '__main__':
    main()
