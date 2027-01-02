"""RE-001 #3914. WordToken call from the action 1 decoder."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = ROOT / 'research/work-items'
spec = importlib.util.spec_from_file_location('frames', PACKETS/'RE-001-abi-frames-38d3880/verify.py')
frames = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frames)
m, require, digest = frames.m, frames.require, frames.digest
WINDOW_PREFIX = 'node115-i3914-alloy-word-token-'
START, SIZE = 0x3918580, 140
DROP = 0x38f9750
CALLER = 0x38d3eb0


def extent(image, start, span):
    fde, = [r for r in image.fdes if r['start'] == start]
    require(fde['end'] == start+span and fde['lsda'] is None, 'leaf extent')


def call(image, start, end, dest):
    if end <= start:
        raise ValueError('call end not after start')
    image.extent(start, end-start)
    code = image.read(start, end-start)
    _, refs = frames.decode(code, start)
    site, = [start+i for i, op, v in refs.values() if op == 'call' and v == dest]
    return dict(start=start, end=end, site=site, call_hex=image.read(site, 5).hex(), sha256=digest(code))


def measure(n, path, joint):
    image = m.Image(path)
    require(digest(image.elf.get_section_by_name('.text').data()) == joint['text_sha256'], 'link')
    table = image.elf.get_section_by_name('.symtab')
    funcs = {s['st_value']: s for s in table.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'}
    y, = [v for v, f in funcs.items() if 'WordToken' in f.name and '11decode_from17' in f.name]
    caller, = [v for v, f in funcs.items() if '9d_38d3eb017' in f.name]
    site = call(image, caller, caller+funcs[caller]['st_size'], y)
    require(funcs[y]['st_size'] == SIZE, 'symbol extent')
    tf, t = frames.trees.unwind(n, START, SIZE, 0, 0)
    sf, s = frames.trees.unwind(image, y, SIZE, 0, 0)
    require(frames.same(t, s), 'unwind')
    a, b = n.read(START, SIZE), image.read(y, SIZE)
    extent(n, START, SIZE)
    extent(image, y, SIZE)
    bounds, left = frames.decode(a, START)
    other, right = frames.decode(b, y)
    require(bounds == other and len(bounds) == 47 and list(left) == list(right) == [49, 70], 'calls')
    entries = sorted((r for r in image.elf.get_section_by_name('.rela.text').iter_relocations()
                      if y <= r['r_offset'] < y+SIZE), key=lambda r:r['r_offset'])
    drop = joint['helpers'][str(DROP)]
    require(drop['differences'] == [] and drop['source_length'] == drop['target_length'] == 213,
            'error helper comparison')
    dest = drop['linked']
    require('drop_in_place$LT$alloy_sol_types..errors..Error' in funcs[dest].name and
            digest(image.read(dest, 213)) == drop['source_hash'] and
            digest(n.read(DROP, 213)) == drop['target_hash'], 'shared drop')
    fields = []
    for off, rel in zip(left, entries, strict=True):
        sym = table.get_symbol(rel['r_info_sym'])
        add = rel['r_addend']
        require(rel['r_offset'] == y+off and rel['r_info_type'] == 4 and
                left[off] == (off-1, 'call', DROP) and right[off] == (off-1, 'call', dest)
                and sym['st_value']+add+4 == dest, 'direct drop')
        fields.append(dict(offset=off, width=4, kind=4, target=DROP, linked=dest,
                           base=sym['st_value'], addend=add, symbol=funcs[dest].name))
    result = frames.compare(b, a, fields)
    require(result['relocation_qualified'], 'word')
    for i in range(SIZE):
        changed = frames.mutated(b, i)
        # Bytes inside a field must still resolve to the same checked function.
        if frames.compare(changed, a, fields)['relocation_qualified']:
            require(any(m.dest(changed, y, f['offset']) != dest for f in fields), 'corrupt call')
    for f in fields:
        require(not frames.compare(b, a, [f])['relocation_qualified'], 'missing field')
        require(m.dest(frames.mutated(a, f['offset']), START, f['offset']) != DROP, 'node redirect')
    for img, addr in ((n, START), (image, y)):
        for span in (139, 141):
            require(frames.abi.rejected(lambda: extent(img, addr, span)), 'extent')
    row = dict(start=START, end=START+SIZE, linked=y, symbol=funcs[y].name,
               target_hash=digest(a), source_body_sha256=digest(b), source_offset=0,
               relocations=fields, target_frame=tf, source_frame=sf, comparison=result)
    return dict(target_sha256=frames.abi.TARGET_SHA, text_sha256=joint['text_sha256'],
                records=[row], caller=site, drop=drop), b


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start'] == START and row['end'] == START+SIZE and len(row['relocations']) == 2 and
            row['comparison']['relocation_qualified'] and row['source_body_sha256'] == bodies_sha, 'word')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base+'/bodies.bin', base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'3918580', component='foundation', dependency='vendored-crates',
                  target='node115', label='Alloy WordToken decode_from for action 1 (0x3918580)',
                  start=START, end=START+SIZE, target_body_sha256=row['target_hash'],
                  source=dict(path=binary,encoding='binary',offset=0,length=SIZE,body_sha256=bodies_sha),
                  source_kind='alloy-sol-types 1.6.1, rustc 1.95.0 ThinLTO',
                  boundary_basis='Complete node and rebuilt FDEs, STT_FUNC and two checked .rela.text fields',
                  evidence=evidence, relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={binary:bodies_sha,evidence:census_sha})


def control(path):
    image = m.Image(path/'release/core_writer_decoders')
    f, = [f for f in image.elf.get_section_by_name('.symtab').iter_symbols()
          if 'WordToken' in f.name and '11decode_from17' in f.name]
    y = f['st_value']
    require(f['st_size'] == 144, 'control extent')
    extent(image, y, 144)
    body = image.read(y, 144)
    return dict(start=y, end=y+144, symbol=f.name, body=body.hex(), sha256=digest(body))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', type=Path)
    parser.add_argument('base', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    n = m.Image(frames.abi.TARGET)
    require(digest(n.data) == frames.abi.TARGET_SHA, 'digest')
    joint = json.loads((PACKETS/'RE-001-abi-string-38d3490/census.json').read_text())
    doc, body = measure(n, args.folder/'a/probe', joint)
    require((doc, body) == measure(n, args.folder/'b/probe', joint), 'repeat')
    doc['control'] = control(args.base/'a')
    require(doc['control'] == control(args.base/'b'), 'repeat control')
    doc['target_caller'] = call(n, CALLER, 0x38d47a1, START)
    require(doc['target_caller']['site'] == 0x38d40a9, 'xref')
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, 'replay')
    row, = doc['records']
    print('node115', doc['target_sha256'], 'two links', doc['text_sha256'])
    print('0x38d40a9 -> 0x3918580', hex(doc['caller']['site']), '->', hex(row['linked']))
    print(row['comparison']['raw_equal_bytes'], 'raw of 140, 132 outside fields')
    print('two PLT32 +49/+70 -> 0x38f9750', hex(doc['drop']['linked']))
    print('control', hex(doc['control']['start']), '144 bytes')
    print('per link rejected 140 byte changes, two redirects, two missing fields and four extents')


if __name__ == '__main__':
    main()
