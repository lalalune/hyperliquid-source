"""RE-005 #3912. Compare the upper OutcomeDeployOperation equality instance."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(HERE.parent/'RE-005-vote-compare-4d3ae00'))
import link as L
from byte_progress import compare, digest, load_registry, require
import register_census_delta

V = L.V
START, END = 0x5432280, 0x5432724
WINDOW_PREFIX = 'node115-aw-upper-outcome-eq-'
# Ordered direct edges in the node. Recheck each against the object symbol and callee.
DIRECT = [0x532fe30, 0x4e07d10, 0x534b7a0, 0x5431900, 0x5241290, 0x581caa0,
          0x50ffb00, 0x5434d10, 0x4e07d10, 0x50ffb90, 0x5431900, 0x50ffc10]


def select(directory):
    V.rows.MINIMUM = 74
    functions = V.functions(directory.resolve())
    name, = [n for n in functions if '22OutcomeDeployOperationNtNt' in n and n.endswith('9PartialEq2eq')]
    return functions, name


def witness(image, packet, filename, address):
    folder = HERE.parent/packet
    doc = json.loads((folder/filename).read_bytes())
    require(doc['target_sha256'] == V.insert.SHA, 'witness target')
    row, = [r for r in doc['records'] if r['start'] == address]
    target = image.body(address)
    code = (folder/'bodies.bin').read_bytes()[row['source_offset']:][:len(target)]
    require(row['end'] == address + len(target) and digest(code) == row['source_body_sha256']
            and compare(code, target, row['relocations'])['relocation_qualified'], packet)
    return digest(code)


def inspect(image, directory):
    functions, name = select(directory)
    code, fields, frame = L.rebuild(directory, [name])[name]
    require(len(code) == END-START and len(fields) == 26 and image.fdes[START]['section'] == '.text',
            'object extent')
    require(frame == L.frame(image.data, image.fdes[START], len(code)), 'CIE or CFI')
    target, observations = V.compare(image, START, code, fields, b'')
    direct = iter(DIRECT)
    operands, masks, helpers = [], [], {}
    for r, seen in zip(fields, observations, strict=True):
        off, symbol, kind = r['offset'], r['symbol'], r['kind']
        require(r['addend'] == -4 and code[off:off+4] == bytes(4), 'compiler field')
        if kind == 9:
            require(symbol == seen['imported'] == 'bcmp', 'import')
            dest = 0x64df9f8
        elif kind == 2:
            require(seen['switch_entries'] == 13 and off == 60, 'switch')
            dest = 0x9243e4
        else:
            require(kind == 4, 'unexpected operand')
            dest = next(direct)
            body, rel, lsda = V.describe(functions[symbol])
            helper = dict(symbol=symbol, object_bytes=len(body), object_sha256=digest(body),
                          target_bytes=len(image.body(dest)), target_sha256=digest(image.body(dest)))
            if dest == 0x4e07d10:
                require('5L1Map' in symbol and len(body) == 863, 'map specialization')
                helper['alternate_source'] = witness(image, 'RE-001-i3914-l1-map-eq-and-cmp-wave2',
                                                      'records.json', dest)
            elif dest == 0x5241290:
                require('17OutcomeSettlement' in symbol and len(body) == 1344, 'settlement set')
                helper['alternate_source'] = witness(image, 'RE-005-i3912-settlement-iterator',
                                                      'census.json', dest)
            else:
                _, child = V.compare(image, dest, body, rel, lsda)
                helper['operands'] = child
            require(helpers.setdefault(hex(dest), helper) == helper, 'changed helper')
        operands.append(dict(field=r, expected=dest, observed=seen))
        masks.append(dict(offset=off, kind=kind, width=4, addend=-4))
    require(next(direct, None) is None and len(helpers) == 10, 'direct edge count')

    def valid(data):
        return (len(data) == len(code) and compare(code, data, masks)['relocation_qualified']
                and all(START + m['offset'] + 4 + struct.unpack_from('<i', data, m['offset'])[0]
                        == op['expected'] for m, op in zip(masks, operands, strict=True)))

    require(valid(target) and not valid(target[:-1]) and not valid(target+b'\0'), 'extent control')
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad), f'undetected mutation at {i}')
    raw = compare(code, target, masks)
    return code, dict(start=START, end=END, symbol=name, target_sha256=digest(target),
                      source_offset=0, source_body_sha256=digest(code), comparison=raw, relocations=masks,
                      operands=operands, helpers=helpers, frame=frame)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require((r['start'], r['end'], r['source_body_sha256']) == (START, END, bodies_sha), 'scope')
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    window = dict(id=WINDOW_PREFIX+format(START, 'x'), component='action-wire', target='node115',
                  label='OutcomeDeployOperation::eq with inline SetSubDeployers comparison (0x5432280)',
                  start=START, end=END, target_body_sha256=r['target_sha256'],
                  source=dict(path=source, encoding='binary', offset=0, body_sha256=bodies_sha),
                  source_kind='independent Rust equality rebuild',
                  boundary_basis='Complete .text FDE, matching STT_FUNC, CIE and CFI, no LSDA',
                  evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={source: bodies_sha, proof: census_sha})


# Shard adapter from RE-005-outcome-eq-4e0a200.
def register(records):
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(L.SHARD.read_bytes())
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
    L.SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(L.INDEX.read_bytes())['evidence_sha256']
    L.replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 3, 'need three build directories')
    image = V.insert.Target()
    print('RE-005 #3912 Linux x86-64 node #115', V.insert.SHA)
    caller, site = 0x54330d0, 0x54331d6
    tail = image.body(caller)[site-caller:][:5]
    require(tail == b'\xe9'+struct.pack('<i', START-site-5), 'validator tail jump')
    print(hex(caller), hex(site), tail.hex(), '->', hex(START))
    control, symbol = select(args.builds[2])
    negative = V.describe(control[symbol])[0]
    require(len(negative) == 1093 != END-START, 'derived vector control')
    code, row = inspect(image, args.builds[0])
    require((code, row) == inspect(image, args.builds[1]), 'repeatability')
    print('derived', len(negative), 'selected', len(code), 'repeated', digest(code))
    print('equal CIE and CFI instructions, no LSDA, 13 switch entries, 13 bcmp references')
    for a, helper in row['helpers'].items():
        print(a, helper['object_bytes'], helper['target_bytes'],
              'alternate packet' if 'alternate_source' in helper else 'same build')
    print('rejected truncation, extension and 1188 individual byte mutations')
    print('raw', row['comparison']['raw_equal_bytes'], 'fixed', row['comparison']['equal_non_relocation_bytes'])
    doc = dict(target_sha256=V.insert.SHA, derived_sha256=digest(negative), records=[row])
    for file, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register(doc['records'])
