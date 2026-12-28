#!/usr/bin/env python3
"""RE-010. Full #115 selector body and all 92 jump entries."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / 'RE-010-node115-key-selector'
spec = importlib.util.spec_from_file_location('key', PREVIOUS / 'verify.py')
key = importlib.util.module_from_spec(spec)
spec.loader.exec_module(key)
d, require = key.d, key.require
BASE, TABLE, SIZE = key.BASE, key.TABLE, key.SIZE
FLAGS = [*key.FLAGS, '-Cno-prepopulate-passes', '-Cpasses=function(memcpyopt),default<O3>']
HASHES = {
    'records.json': '2cb4bce16d696efcd85e3f20d73f57cb564ebeed57b73d91ed48e39fcbbae838',
    'verify.py': '3a1254b725b0d06c1ff20810e13c041fa68821a8d3fc05c58ad7cbda71ea5de8',
    'kroot.rs': 'b9f96c36d4cd8a145465e237fa9058d0f4e3ba6e8ab898fa55bec7ebf06fced3',
    'rebuilt.hex': '278defcceaab54ee644bccf1c805ef1e8f593726c5a464b8a6a9c4c47b8fc839',
}


def compile_sources(files):
    with TemporaryDirectory(dir=key.ROOT / 'work') as temp:
        for name, data in files.items():
            (Path(temp) / name).write_text(data, encoding="utf-8")
        subprocess.run(['rustc', '+1.95.0', *FLAGS, 'kroot.rs'], cwd=temp, check=True)
        return key.extract(d.Object((Path(temp) / 'kroot.o').read_bytes()))


def audit():
    image = d.read_target(d.NODE.read_bytes())
    require(image.exact_fde(BASE) == (BASE, BASE+SIZE), 'native extent')
    pos = image.offset(BASE)
    target = image.blob[pos:pos+SIZE]
    offsets = struct.unpack_from('<92i', image.blob, image.offset(TABLE))
    for name, sha in HASHES.items():
        require(d.digest((PREVIOUS / name).read_bytes()) == sha, name)
    prior = json.loads((PREVIOUS / 'records.json').read_text(encoding="utf-8"))
    files = key.inputs()
    require(prior['target_sha256'] == d.SHA and prior['target_body_sha256'] == d.digest(target),
            'previous target')
    require({k: d.digest(v.encode()) for k, v in files.items()} == prior['inputs'], 'source hashes')
    _, original, jumps, fields = key.extract(key.compile_object(files))
    require(original == bytes.fromhex((PREVIOUS / 'rebuilt.hex').read_text(encoding="utf-8")), 'original body')
    routes, linked, baseline = key.analyze(original, jumps, fields, target, offsets)
    require(baseline == prior['comparison'] and routes == prior['routes'], 'baseline')
    print('RE-010 node #115', d.SHA)
    print('Original build reproduced. Residuals', baseline['non_relocation_difference_offsets'])

    result = compile_sources(files)
    require(result == compile_sources(files), 'build disagreement')
    symbol, body, table, relocations = result
    require(len(table) == len(routes) == 92 and table == jumps and
            [BASE+x for x in table] == [TABLE+x for x in offsets], 'dispatch indices')
    source = d.decode(body, 0)
    native = d.decode(target, BASE)
    require(list(source) == [pc-BASE for pc in native], 'instruction boundaries')
    require(len(relocations) == len(linked) == 30, 'relocation count')
    for old, new in zip(fields, relocations, strict=True):
        require(all(old[k] == new[k] for k in ('offset', 'width', 'kind', 'addend', 'method')),
                'binding')
        off = new['offset']
        dest = linked[off]
        require(body[off:off+4] == bytes(4), 'source displacement')
        op, = [i for i in source.values() if i.address+i.size == off+4]
        require(op.mnemonic == ('lea' if dest == TABLE else 'call'), 'operand')
        require(BASE+off+4+struct.unpack_from('<i', target, off)[0] == dest, 'destination')
        if dest != TABLE:
            image.exact_fde(dest)
        new['destination'] = hex(dest)
    for i, r in enumerate(routes):
        path = key.walk(source, table[i])
        require([o.address for o in path] ==
                [o.address-BASE for o in key.walk(native, r['target'])], 'control flow')
        if r['call']:
            require(path[-1].address+BASE == r['call'] and
                    linked[path[-1].address+1] == r['destination'], 'call binding')
    comparison = d.compare(body, target, relocations)
    require(comparison['relocation_qualified'] and not comparison['raw_equal'], 'comparison')
    mask = {r['offset']+i: r['offset'] for r in relocations for i in range(4)}
    for i in range(SIZE):
        altered = bytearray(target)
        altered[i] ^= 1
        require(d.compare(body, altered, relocations)['relocation_qualified'] == (i in mask), i)
        if i in mask:
            off = mask[i]
            require(BASE+off+4+struct.unpack_from('<i', altered, off)[0] != linked[off], 'operand')
    raw_table = bytearray(struct.pack('<92i', *offsets))
    for i in range(len(raw_table)):
        raw_table[i] ^= 1
        require([BASE+x for x in table] != [TABLE+x for x in struct.unpack('<92i', raw_table)], i)
        raw_table[i] ^= 1

    print(f'{BASE:#x}..{BASE+SIZE:#x} Two builds agree, {len(routes)} table entries,',
          len(linked)-1, 'call sites')
    print(f'raw={comparison["raw_equal_bytes"]}/{SIZE} fields={len(mask)//4} '
          f'residual={comparison["non_relocation_difference_offsets"]}')
    print(SIZE, 'instruction bytes and', len(raw_table), 'table bytes individually checked')
    record = dict(name='key-selector', start=BASE, end=BASE+SIZE, length=SIZE,
                  target_sha256=d.digest(target), source_body_sha256=d.digest(body),
                  symbol=symbol, relocations=relocations, comparison=comparison)
    report = dict(sha256=d.SHA, builds=[record], flags=FLAGS, routes=routes, table=TABLE,
                  target_offsets=offsets, source_offsets=table, inputs=prior['inputs'],
                  previous=HASHES, baseline=baseline, capstone=d.capstone.__version__,
                  controls=SIZE+len(raw_table),
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines())
    return {'records.json': json.dumps(report, indent=2)+'\n', 'rebuilt.hex': body.hex()+'\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in audit().items():
        path = HERE / name
        if args.write:
            path.write_text(data, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == data, name)
