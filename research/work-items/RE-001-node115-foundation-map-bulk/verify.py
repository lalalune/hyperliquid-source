"""Node #115 L1Map construction from unsorted, potentially duplicated rows."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

HERE = Path(__file__).resolve().parent
wide = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-map-wide/verify.py'))
promotion = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-map-promotion/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

bucket, direct = wide['bucket'], wide['direct']
linked, source, sha = wide['linked'], wide['source'], wide['sha']
matches = wide['matches']
SITES = {
    0x27e325f: 'e81cd35b0048395c2430742a',
    0x27e3295: '488d3db841e1fdbe0d000000e82af06400',
    0x5f7454: b'duplicate key'.hex(),
    0x2da060b: '4983ff40763b',
    0x2da06ad: '4983ff15731a',
    0x2da05d4: '75ea48b8000000000000008048ffc0',
    0x2dacb9c: '4d85e4745c4969cc30010000',
    0x2dacbc9: 'e812415fff',
    0x2dacc14: '31f6e8456e72ff',
    0x26cb7f7: '3b72e87dec',
    0x26c9d0c: '483b48f073ea',
}


def context(image):
    for pc, value in SITES.items():
        expected = bytes.fromhex(value)
        require(direct['read_at'](image,pc,len(expected)) == expected, f'site {pc:#x}')
    for a in [0x27e3150,0x2da0580,0x2dacaf0,0x23a0ce0,0x24d3a60,0x26cb7a0,0x26c9cd0]:
        image.exact_fde(a)


def inputs(directory):
    roots, objects = {}, {}
    for path in sorted(directory.glob('driver.bulk.*.rcgu.o')):
        build = bucket['Build'](path.read_bytes())
        for name, section, pos in build.symbols:
            if not section:
                continue
            objects[name] = build, section, pos
            found = re.fullmatch(r'_ZN4bulk7(CASE\d{3})5BUILD17h[0-9a-f]+E', name)
            if found:
                (offset,k,add,(label,sec,ptr)), = build.operands(section)
                require((offset,k,add,ptr) == (pos,1,0,0), 'method pointer')
                key = bucket['code_symbol'](build,label,sec)
                require('l1_map18L1Map' in key and '16from_unique_rows' in key, 'method')
                roots[found[1]] = key
    require(len(roots) == 34, 'layout count')
    return objects, roots


def pick(image, objects, roots, start, target, candidates):
    choices = []
    for layout in candidates:
        symbol = roots[layout]
        body, fields = source(objects,symbol)
        if not compare(body,target,fields)['relocation_qualified']:
            continue
        edges = promotion['promotion_edges'](image,objects,start,symbol,target)
        for edge in edges:
            if edge.get('operation') == '' and 'drop_in_place' in edge['symbol']:
                edge['operation'] = 'drop_in_place'
        passed = [edge['operation'] for edge in edges if matches(edge)]
        if {'shrink_to','insertion_sort_shift_left'}.issubset(passed):
            choices.append((-len(passed), layout, edges))
    if choices:
        _, layout, edges = min(choices)
        return layout, edges, sorted(key for _,key,_ in choices)


EXPECTED_VALIDATION_TXT_EXACT = ['bulk-save', 'Rejected two unsigned layouts and a real, same-width sort substitution.', '105 bulk constructors, 44169 bytes, 41127 raw', "Helpers: {'BTreeMap::from_iter': 60, 'shrink_to': 69, 'insertion_sort_shift_left': 72, 'drop_in_place': 24, 'driftsort_main': 6}", "Open: {'BTreeMap::from_iter': 45, 'drop_in_place': 18, 'driftsort_main': 87, 'drop': 6}", '11 sites, 105 opcodes, 816 redirects checked.', '163 new, 173 rechecked, 111159 bytes total.', 'bulk-repeat', 'Rejected two unsigned layouts and a real, same-width sort substitution.', '105 bulk constructors, 44169 bytes, 41127 raw', "Helpers: {'BTreeMap::from_iter': 60, 'shrink_to': 69, 'insertion_sort_shift_left': 72, 'drop_in_place': 24, 'driftsort_main': 6}", "Open: {'BTreeMap::from_iter': 45, 'drop_in_place': 18, 'driftsort_main': 87, 'drop': 6}", '11 sites, 105 opcodes, 816 redirects checked.', '163 new, 173 rechecked, 111159 bytes total.', '     Running tests/map_bulk.rs (work/foundation-wave20-integrated/test-liner/debug/deps/map_bulk-ed463bcf363d56de)', '', 'running 3 tests', 'test wide_rows_use_a_tree_unless_empty ... ok', 'test separated_duplicates_reject_every_row_and_release_each_value_once ... ok', 'test both_sort_paths_preserve_pairs_and_switch_after_sixty_four ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, objects, roots):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    context(image)
    by_size = defaultdict(list)
    for layout, symbol in roots.items():
        body, fields = source(objects,symbol)
        require(all(f['offset'] >= 4 for f in fields), 'masked prefix')
        by_size[len(body), body[:4]].append(layout)
    rows, helpers, code = {}, defaultdict(list), bytearray()

    def add(a, name, dep, **kwargs):
        body, fields = source(objects,name)
        target = linked(image,a)
        metrics = compare(body,target,fields)
        require(metrics['relocation_qualified'] and a not in rows, 'body')
        rows[a] = dict(start=a, end=a+len(body), symbol=name, dependency=dep,
                       method='drop_in_place' if 'drop_in_place' in name else promotion['operation'](name), source_offset=len(code),
                       source_body_sha256=sha(body), target_body_sha256=sha(target),
                       relocations=fields, comparison=metrics, **kwargs)
        code.extend(body)

    base, text = image.text_bytes()
    for start in image.starts:
        end = image.fde_ends[start]
        if not base <= start < end <= base + len(text):
            continue
        candidates = by_size.get((end-start, text[start-base:start-base+4]))
        if not candidates:
            continue
        target = linked(image,start)
        choice = pick(image,objects,roots,start,target,candidates)
        if not choice:
            continue
        layout, edges, compatible = choice
        name = roots[layout]
        wide['controls'](*source(objects,name),target,start,edges)
        add(start,name,None,layout=layout,compatible=compatible,bindings=edges)
        for edge in edges:
            if matches(edge):
                addr = edge.get('resolved',edge['destination'])
                helpers[addr].append(dict(parent=start,offset=edge['offset'],symbol=edge['symbol']))

    # Both unsigned layouts pass the parent comparison at this signed-key site.
    signed = 0x2da2170
    require(rows[signed]['compatible'] == ['CASE010'], 'signed lookup')
    for wrong in ('CASE011','CASE012'):
        body, fields = source(objects,roots[wrong])
        target = linked(image,signed)
        require(compare(body,target,fields)['relocation_qualified'], 'signed control parent')
        require(not pick(image,objects,roots,signed,target,[wrong]), 'unsigned layout')

    # Point the 16-byte row at another real 16-byte insertion sort.
    start = 0x2da0580
    row = rows[start]
    require(row['compatible'] == ['CASE031'], 'scalar witness')
    edge, = [e for e in row['bindings'] if e.get('operation') == 'insertion_sort_shift_left']
    require(edge['destination'] == 0x26c9cd0, 'short sort')
    target = bytearray(linked(image,start))
    p = edge['offset']
    struct.pack_into('<i', target, p, 0x26c6b90 - start - p - 4)
    body, fields = source(objects,row['symbol'])
    require(compare(body,target,fields)['relocation_qualified'], 'redirect control')
    require(not pick(image,objects,roots,start,target,[row['layout']]), 'wrong sort')
    print('Rejected two unsigned layouts and a real, same-width sort substitution.')
    parents = list(rows.values())
    print(f"{len(parents)} bulk constructors, {len(code)} bytes, {sum(r['comparison']['raw_equal_bytes'] for r in parents)} raw")
    for a, refs in sorted(helpers.items()):
        name = refs[0]['symbol']
        require(all(source(objects,name) == source(objects,r['symbol']) for r in refs), 'shared helper')
        require('alloc' in name or 'core' in name, 'unexpected helper')
        dep = 'rust-core' if name.startswith('_ZN4core') else 'rust-alloc'
        add(a,name,dep,parents=refs)
    print('Helpers:', dict(Counter(r['method'] for r in rows.values() if r['dependency'])))
    print('Open:', dict(Counter(e['operation'] for p in parents for e in p['bindings']
                               if 'operation' in e and not matches(e))))
    image.blob = bytearray(image.blob)
    for pc in SITES:
        offset = image.offset(pc)
        image.blob[offset] ^= 1
        try:
            context(image)
        except ValueError as exc:
            require(str(exc) == f'site {pc:#x}', 'wrong mutation')
        else:
            raise ValueError('accepted context mutation')
        finally:
            image.blob[offset] ^= 1
    print(f"{len(SITES)} sites, {len(parents)} opcodes, {sum(len(p['bindings']) for p in parents)} redirects checked.")
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), *inputs(args.directory))
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
