"""RE-005 #3912. One Action MessagePack decoder with an outlined UserOutcomeAction read."""
import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = 'research/work-items/RE-005-action-reader-4d8bd80'
WINDOW_PREFIX = 'node115-action-reader-4d8bd80-'
sys.path[:0] = ['research/work-items/RE-010-alt-action-deserializers',
                'research/work-items/RE-005-vote-compare-4d3ae00']
import rebuild as R
import link
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

START, SIZE = 0x4d8bd80, 8989
OPEN = {0x57a6ad0, 0x571e250, 0x56cfd70, 0x56aa8a0, 0x56e71a0, 0x56c4d20}
SEPARATE = {
    0x573d550: ('research/work-items/RE-002-node115-deps-wave-operations/census.json', 'records', 734, 252886),
    0x491de60: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 704, 0),
    0x5706f10: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 786, 262197),
    0x56ff4d0: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 782, 369971),
    0x56c9040: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 760, 97047),
    0x56d9d70: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 766, 247409),
    0x56d7eb0: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 764, 229768),
    0x56dc0c0: ('research/work-items/RE-002-node115-deps-wave-requests/census.json', 'records', 227, 232888),
    0x56a9750: ('research/work-items/RE-008-fam-a-order-decoders/census.json', 'windows', 145, 133674),
    0x56d8c70: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 765, 116002),
    0x56d99b0: ('research/work-items/RE-002-node115-deps-wave-requests/census.json', 'records', 226, 246544),
    0x56c1dd0: ('research/work-items/RE-008-fam-a-order-decoders/census.json', 'windows', 147, 121668),
    0x570d200: ('research/work-items/RE-002-node115-deps-wave-requests/census.json', 'records', 229, 264950),
    0x56b4a70: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 750, 238256),
    0x56e5ac0: ('research/work-items/RE-002-node115-deps-wave-requests/census.json', 'records', 228, 184694),
    0x57389f0: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 810, 518921),
    0x56d1680: ('research/work-items/RE-002-node115-deps-wave-requests/census.json', 'records', 225, 227512),
    0x56b39c0: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 749, 560033),
    0x573d970: ('research/work-items/RE-002-node115-deps-wave-operations/census.json', 'records', 735, 252886),
    0x56f81d0: ('research/work-items/RE-002-node115-deps-wave-operations/census.json', 'records', 719, 509673),
    0x5733c90: ('research/work-items/RE-002-node115-deps-wave-content/census.json', 'records', 806, 47145),
}


@lru_cache(None)
def load(path):
    return json.loads(Path(path).read_bytes())


def separate(im, address):
    path, rows, index, offset = SEPARATE[address]
    record = load(path)[rows][index]
    target = im.body(address)
    source = Path(path).with_name('bodies.bin').read_bytes()[offset:offset+len(target)]
    require(record['start'] == address and record['end'] == im.ends[address]
            and record['target_body_sha256'] == digest(target)
            and record.get('source_body_sha256', record.get('body_sha256')) == digest(source)
            and compare(source, target, record['relocations'])['relocation_qualified'], 'separate body')
    return dict(path=path, index=index, source_sha256=digest(source))


def unpack_build(folder):
    release = folder/R.TRIPLE/'release'
    exe = release/'alt-action-harness'
    fs = R.read_objects(release/'deps')
    funcs = {n: (b, f) for n, b, f in fs}
    candidates = [n for n, b, f in fs if '..Action$GT$11deserialize' in n and len(b) == SIZE]
    require(len(candidates) == 2, 'Action candidates')
    first = {}
    for name in candidates:
        code, fields = funcs[name]
        ((_, helper),) = [w for g, w in fields if g['offset'] == 0x59]
        require('any_inner' in helper, 'rmp reader')
        first[len(funcs[helper][0])] = name
    require(sorted(first) == [2068, 2263], 'reader sibling control')
    name = first[2263]
    code, fields = funcs[name]
    sibling, refs = funcs[first[2068]]
    require(code == sibling and [f for f, w in fields] == [g for g, w in refs]
            and sum(w != r for (f, w), (g, r) in zip(fields, refs, strict=True)) == 1, 'sibling')
    symbols = subprocess.check_output(['nm', '-S', exe], text=True).splitlines()
    address, = [int(parts[0], 16) for line in symbols if len(parts := line.split()) == 4
                and parts[-1] == name and int(parts[1], 16) == SIZE and parts[2] in ('t', 'T')]
    blob = exe.read_bytes()
    frame, = [x for x in R.eh_frame_records(blob)[1] if x['start'] == address]
    return R.short(name), code, fields, funcs, link.frame(blob, frame, SIZE)


def check(im, folder):
    name, code, fields, funcs, frame = unpack_build(folder)
    target = im.body(START)
    end = START+SIZE
    fde, = [x for x in R.eh_frame_records(im.data)[1] if x['start'] == START]
    text, = [s for s in im.sections if s['name'] == '.text']
    require(text['address'] <= START < end <= text['address']+text['size'] and im.ends[START] == end
            and frame == link.frame(im.data, fde, SIZE), 'complete FDE and CFI')
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = list(cs.disasm(target, START))
    boundaries = {i.address for i in ins}
    require(sum(i.size for i in ins) == SIZE, 'decode')
    calls = {i.address+i.size-4-START: i for i in ins if i.mnemonic == 'call'}
    require(len(calls) == 101, 'calls')
    for pc in [0x4ad0505, 0x4ad10c6]:
        require(im.at(pc, 1) == b'\xe8' and im.operand(pc, 1) == START, 'incoming')
    print('Reader object candidates 2068 and 2263, target', len(im.body(0x491de60)))
    ops = []
    for g, w in fields:
        off, (kind, arg) = g['offset'], w
        dest = im.operand(START, off)
        op = dict(offset=off, destination=dest, kind=kind)
        require(g['width'] == 4 and g['addend'] == -4 and code[off:off+4] == bytes(4), 'field')
        if kind == 'symbol':
            call = calls.pop(off)
            op['symbol'] = R.short(arg)
            if g['kind'] == 9:
                require(arg == 'memcpy' and dest == 0x64df508 and call.bytes[:2] == b'\xff\x15', 'GOT')
                op['status'] = 'import'
            else:
                require(g['kind'] == 4 and call.bytes[0] == 0xe8, 'direct')
                body, refs = funcs[arg]
                child = im.body(dest)
                op.update(source_bytes=len(body), source_sha256=digest(body), target_bytes=len(child),
                          target_sha256=digest(child))
                if len(body) == len(child) and compare(body, child, [r for r, _ in refs])['relocation_qualified']:
                    op['status'] = 'same build'
                elif dest in SEPARATE:
                    op.update(status='separate', witness=separate(im, dest))
                else:
                    require(dest in OPEN, 'unknown mismatch')
                    op['status'] = 'open'
                if dest == 0x57a6ad0:
                    require(off == 0x23b and 'UserOutcomeAction' in arg and len(body) == 66, 'outcome')
                    labels = [v for _, (k, v) in refs if k == 'strings']
                    require(labels == [[s.hex() for s in (b'splitOutcome', b'mergeOutcome',
                                                         b'mergeQuestion', b'negateOutcome')]], 'variants')
        else:
            require(g['kind'] == 2 and R.refers(im, START, off, w), 'data')
            if kind == 'table':
                require(dest == 0x914c74 and len(arg) == 92 and arg[79] == 0x232
                        and all(START+j in boundaries for j in arg), 'switch')
                op['entries'] = arg
            elif kind == 'strings':
                op['labels'] = [bytes.fromhex(s).decode() for s in arg]
            else:
                op['literal'] = bytes.fromhex(arg).decode()
        ops.append(op)
    require(not calls and Counter(o['kind'] for o in ops) ==
            dict(symbol=101, bytes=93, strings=87, table=1), 'fields')
    counts = Counter(o['status'] for o in ops if 'status' in o)
    require(counts['same build'] in (67, 68) and counts['same build']+counts['separate'] == 87
            and counts['open'] == 6 and counts['import'] == 8, 'call status')
    masks = [g for g, _ in fields]
    raw = compare(code, target, masks)
    require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == SIZE-4*len(fields), 'mask')
    print('0x4d8bd80..0x4d8e09d', raw['raw_equal_bytes'], 'raw', raw['non_relocation_bytes'], 'fixed')
    print('93 literals, 87 string lists, 92 switch entries. Calls', dict(counts))
    print('Unmatched', [hex(o['destination']) for o in ops if o.get('status') == 'open'])
    row = dict(start=START, end=end, symbol=name, frame=frame, source_offset=0,
               source_body_sha256=digest(code), target_sha256=digest(target), comparison=raw,
               relocations=masks, operands=ops)
    return dict(target_sha256=R.SHA, records=[row]), code


def controls(im, doc, code):
    from elftools.elf.elffile import ELFFile
    with R.NODE.open('rb') as stream:
        elf = ELFFile(stream)
        dyn = elf.get_section_by_name('.dynsym')
        slot, = [r['r_offset'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                 if r['r_info_type'] == 6 and dyn.get_symbol(r['r_info_sym']).name == 'memcpy'
                 and r['r_addend'] == 0]
        require(slot == 0x64df508, 'memcpy import')
    row, = doc['records']
    fields = row['relocations']
    fixed = set(range(SIZE)) - {f['offset']+j for f in fields for j in range(4)}
    target = im.body(START)

    def valid(body):
        return (len(body) == SIZE and all(body[j] == code[j] for j in fixed)
                and all(START+o['offset']+4+struct.unpack_from('<i', body, o['offset'])[0]
                        == o['destination'] for o in row['operands']))

    require(valid(target) and not valid(target[:-1]) and not valid(target+b'\0'), 'bounds')
    for j in range(SIZE):
        changed = bytearray(target)
        changed[j] ^= 1
        require(not valid(changed), 'mutation')
    for j in range(len(fields)):
        require(not compare(code, target, fields[:j]+fields[j+1:])['relocation_qualified'], 'omitted')
    switch, = [o for o in row['operands'] if o['kind'] == 'table']
    entries = switch['entries']
    for i in range(len(entries)):
        wrong = entries.copy()
        wrong[i] += 1
        require(not R.refers(im, START, switch['offset'], ('table', wrong)), 'shifted switch')
    sibling = im.body(0x2bd6140)
    require(len(sibling) == 9014 and not valid(sibling)
            and im.at(im.operand(0x2bd6372, 3), 17) == b'UserOutcomeAction', 'inline control')
    print('Rejected 9014-byte sibling, +/-1 lengths, 8989 XOR-1 mutations, 282 omissions, 92 shifted cases.')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=4)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 4, 'separate builds')
    print('RE-005 #3912 node #115 Linux x86-64', R.SHA)
    im = R.Image(R.NODE.read_bytes())
    doc, code = check(im, args.builds[0])
    require((doc, code) == check(im, args.builds[1]), 'builds differ')
    alt, other = check(im, args.builds[2])
    require((alt, other) == check(im, args.builds[3]), 'alternate builds differ')
    require(code == other, 'changed Action body')
    row, peer = doc['records'][0], alt['records'][0]
    operands = peer.pop('operands')
    require(peer == {k: v for k, v in row.items() if k != 'operands'}, 'changed Action structure')
    changes = []
    for x, y in zip(row['operands'], operands, strict=True):
        if x != y:
            require(x['offset'] == y['offset'] and x['destination'] == y['destination']
                    and x['symbol'] == y['symbol'], 'changed destination')
            changes.append(y)
    require({o['destination'] for o in changes} == {0x573d550, 0x573d970, 0x56f81d0}, 'placement')
    doc['alternate_helpers'] = changes
    print('Same Action object at both build paths, helper changes',
          [hex(o['destination']) for o in changes])
    controls(im, doc, code)
    print('Identical object comparison, CIE and CFI, no LSDA')
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', code)]:
        path = HERE/filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, digest(data))
    if args.register:
        register()


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    row, = records
    require(row['start'] == START and row['end'] == START+SIZE, 'scope')
    window = dict(
        id=WINDOW_PREFIX+'rmp', component='action-wire', target='node115', start=START, end=START+SIZE,
        target_body_sha256=row['target_sha256'],
        label='Action::deserialize MessagePack with separate UserOutcomeAction reader (25-26 same-build call gaps)',
        boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI, no LSDA',
        source_kind='Rust RE-010 deserialization harness with outlined UserOutcomeAction, rustc 1.95.0',
        source=dict(path=source, encoding='binary', offset=0, body_sha256=row['source_body_sha256']),
        evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={source: bodies_sha, proof: census_sha})


# Shard adapter from RE-005-outcome-eq-4e0a200.
def register():
    require(HERE == ROOT/REL, 'packet path')
    records = json.loads((HERE/'census.json').read_bytes())['records']
    shard_path = ROOT/'research/byte-windows/fp-action-wire.json'
    index = ROOT/'research/byte-windows.json'
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(shard_path.read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(shard, evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    shard_path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
