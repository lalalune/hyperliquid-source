"""Replay the MessagePack HIP-3 SetSubDeployerInput writer at 0x45a09f0 against Linux node #115."""
import argparse
from copy import deepcopy
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [
    str(HERE.parent / d)
    for d in ('RE-010-alt-action-serializers', 'RE-010-i3912-action-wire-unwind-records')
]
import rebuild as rb
import records as frames
from byte_progress import digest, require

START, END, CALLER = 0x45a09f0, 0x45a11c3, 0x467bc00
LITERALS = [b'SetSubDeployerInput', b'variant', b'Address', b'User', b'user', b'allowed']
BODY, DOC = HERE / 'body.bin', HERE / 'record.json'
VARIANT_OFF, ADDRESS_OFF = 364, 612
GROW_ONE_OFFSETS = [502, 871, 1025, 1187]


def bindings(node, record):
    """Decode all external operands and follow R_X86_64_RELATIVE slots in #115."""
    operands = node.operands(START, END)
    rows = record['relocations']
    require(sorted(operands) == [field['offset'] for field in rows], 'operand coverage')
    frames.close.check_fields(node, START, rows, operands)
    result = []
    for field in rows:
        offset = field['offset']
        _, address = operands[offset]
        dest = address
        if field['kind'] == 9:
            kind, dest = node.dynamic[address]
            require(kind == 8, 'relative slot')
        result.append([offset, hex(address), hex(dest)])
    return result


def caller(image, caller_start, writer):
    parent = next(
        r for r in json.loads((rb.HERE / 'comparison.json').read_text())['records']
        if r['start'] == caller_start
    )
    calls = [
        f['offset']
        for f in parent['relocations']
        if f['kind'] == 4 and image.operand(caller_start, f['offset']) == writer
    ]
    require(len(calls) == 1 and image.at(caller_start + calls[0] - 1, 1) == b'\xe8', 'incoming call')
    return caller_start + calls[0] - 1


def extract(folder, image, node):
    objects = sorted((folder / 'target' / rb.TRIPLE / 'release/deps').glob('alt_action_harness-*.rcgu.o'))
    candidates, shared = [], {}
    for path in objects:
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        functions, data = rb.read_object(path)
        shared.update(data)
        for name, code, fields in functions:
            if 'ContentSerializer' in name and 'serialize_newtype_struct' in name and len(code) >= 1750:
                print('object', len(code), digest(code), name)
                if len(code) == END - START:
                    candidates.append((path, name, code, fields))
    require(len(candidates) == 1, 'one complete 2003-byte writer')
    path, name, code, fields = candidates[0]
    fields = [
        (f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == 2 else w)
        for f, w in fields
    ]
    (r,), body = rb.records(image, {START: ((name, code, fields), 'literals')}, b'')
    obj = frames.unwind.Object(path.read_bytes())
    (names, sec, offset, size), = [fn for fn in obj.functions() if name in fn[0] and fn[3] == len(body)]
    require(obj.relaxed(sec, offset, body, image.body(START)), 'relocation instruction')
    result = frames.unwind.cause(obj.frame(sec, offset), node.unwind.frame(START))
    frame = frames.record(
        obj, name, sec, offset, START, size - 4 * len(fields), result, 'hip3-sub-deployer-rmp'
    )
    return dict(target_sha256=rb.SHA, records=[r], targets=bindings(node, r), frame=frame), body


def resolved_record(doc):
    """Compare only across build roots, after object extraction and target replay.

    Object.frame() resolves the CIE back-reference and both FDE relocations.
    Keep the complete raw record for repeated builds in the same checkout.
    """
    result = deepcopy(doc)
    frame = result['frame']
    code, table = frame['fde_relocations']
    name = frame['symbol']
    require(code == [8, 2, name, 0], 'FDE must refer to the compiled writer')
    require(re.fullmatch(r'GCC_except_table[0-9]+', table[2])
            and table == [17, 2, table[2], 0], 'FDE must refer to the exception table')
    base = rb.short(name)
    require(base == result['records'][0]['symbol'] and re.fullmatch(r'17h[0-9a-f]{16}E', name[len(base):]),
            'Rust writer identity')
    frame['symbol'] = code[2] = base
    table[2] = 'GCC_except_table'
    fde = bytes.fromhex(frame['fde'])
    back = int.from_bytes(fde[4:8], 'little')
    require(back >= len(bytes.fromhex(frame['cie'])) + 4 and back % 4 == 0, 'CIE displacement')
    frame['fde'] = (fde[:4] + bytes(4) + fde[8:]).hex()
    return result


def replay(image, node, doc, body):
    require(doc['target_sha256'] == rb.SHA and len(body) == END - START, 'digest or length')
    record, = doc['records']
    require((record['start'], record['end'], record['source_offset']) == (START, END, 0), 'extent')
    require(
        len(record['relocations']) == 49
        and all(f['addend'] == -4 and f['width'] == 4 and f['kind'] in (2, 4, 9) for f in record['relocations']),
        'fields',
    )
    total = rb.measure(image, [record], body)
    require([bytes.fromhex(v) for k, v in record['refers'] if k == 'bytes'] == LITERALS, 'wire names')
    require(bindings(node, record) == doc['targets'], 'resolved target')
    offsets = {f['offset'] for f in record['relocations']}
    require({VARIANT_OFF, ADDRESS_OFF} <= offsets, 'nested serializers')
    grow_offsets = []
    for i, (field, (kind, v)) in enumerate(zip(record['relocations'], record['refers'], strict=True)):
        if kind == 'bytes':
            require(field['kind'] == 2, 'literal reference')
        else:
            require(kind == 'symbol' and field['kind'] in (4, 9), 'symbol reference')
            if 'grow_one' in v:
                grow_offsets.append(field['offset'])
            if field['offset'] == VARIANT_OFF:
                require('Hip3SubDeployerActionVariant' in v and doc['targets'][i][2] == '0x44a48f0', 'variant')
            if field['offset'] == ADDRESS_OFF:
                require('serialize_newtype_struct' in v and doc['targets'][i][2] == '0x459eb40', 'address')
    require(grow_offsets == GROW_ONE_OFFSETS, 'four grow_one sites including first field')
    frame = doc['frame']
    require(
        frame['start'] == START and frame['literal'] == 1807 and rb.short(frame['symbol']) == record['symbol'],
        'frame identity',
    )
    resolved_record(doc)
    require(frames.verdict(node, frame) == frame['result'] == 'equal', 'unwind')
    return total


def controls(image, node, doc, body):
    def changed(change, label):
        bad, data = deepcopy(doc), bytearray(body)
        change(bad, data)
        try:
            replay(image, node, bad, bytes(data))
        except (ValueError, KeyError, IndexError):
            return
        raise ValueError(f'changed input accepted: {label}')

    masked = {
        field['offset'] + k
        for field in doc['records'][0]['relocations']
        for k in range(field['width'])
    }
    free = [i for i in range(len(body)) if i not in masked]
    require(len(free) == 1807, 'expected 1807 non-relocation bytes')

    # Exhaustive negative control over every single non-relocation byte.
    for idx, pos in enumerate(free):
        data = bytearray(body)
        data[pos] ^= 1
        bad = deepcopy(doc)
        bad['records'][0]['source_body_sha256'] = digest(bytes(data))
        try:
            if idx in (0, len(free) // 2, len(free) - 1):
                replay(image, node, bad, bytes(data))
            else:
                rb.measure(image, bad['records'], bytes(data))
        except ValueError:
            continue
        raise ValueError(f'non-relocation byte flip accepted at +{pos}')

    changed(lambda d, b: b.pop(), 'truncated body')
    changed(lambda d, b: b.append(0x90), 'extended body')
    changed(lambda d, b: d['records'][0].update(end=END - 1), 'end - 1')
    changed(lambda d, b: d['records'][0].update(end=END + 1), 'end + 1')
    changed(lambda d, b: d['records'][0]['relocations'].pop(), 'dropped reloc')
    changed(
        lambda d, b: d['records'][0]['relocations'][0].__setitem__(
            'offset', d['records'][0]['relocations'][0]['offset'] + 1
        ),
        'shifted reloc',
    )
    lit_idx = next(i for i, (k, _) in enumerate(doc['records'][0]['refers']) if k == 'bytes')
    changed(
        lambda d, b: d['records'][0]['refers'][lit_idx].__setitem__(1, b'SetSubDeployerInpux'.hex()),
        'literal corruption',
    )
    changed(lambda d, b: d['targets'][0].__setitem__(2, '0x0'), 'target address corruption')
    var_idx = next(i for i, f in enumerate(doc['records'][0]['relocations']) if f['offset'] == VARIANT_OFF)
    changed(lambda d, b: d['targets'][var_idx].__setitem__(2, '0x44a48f1'), 'variant target corruption')
    addr_idx = next(i for i, f in enumerate(doc['records'][0]['relocations']) if f['offset'] == ADDRESS_OFF)
    changed(lambda d, b: d['targets'][addr_idx].__setitem__(2, '0x459eb41'), 'address target corruption')
    changed(lambda d, b: d['frame']['fde_relocations'][0].__setitem__(2, 'other'), 'wrong FDE writer')
    changed(lambda d, b: d['frame']['fde_relocations'][1].__setitem__(3, 1), 'shifted LSDA')
    changed(lambda d, b: d['frame'].update(fde=d['frame']['fde'][:8] + '00000000' + d['frame']['fde'][16:]),
            'zero CIE back-reference')
    print('3 invalid object references rejected')
    for field in ('cie', 'fde', 'lsda'):
        def corrupt(d, b, f=field):
            raw = bytearray.fromhex(d['frame'][f])
            raw[-1] ^= 1
            d['frame'][f] = raw.hex()
        changed(corrupt, f'{field} corruption')
    print(f'{len(free)} non-reloc byte flips and 13 structural/frame corruptions rejected')


def run_build(out_dir):
    proc = subprocess.run(
        ['bash', str(HERE / 'build.sh'), str(out_dir)],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f'build.sh failed:\n{proc.stdout}\n{proc.stderr}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, help='output directory from build.sh')
    parser.add_argument('--rebuild', action='store_true', help='run two fresh offline builds and check determinism')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    node = frames.close.Node()
    image = rb.Image(node.data)
    print('node #115', rb.SHA, 'call', hex(caller(image, CALLER, START)), 'to', hex(START))
    if args.rebuild:
        work = ROOT / 'work'
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='rmp-45a09f0-a-', dir=work) as d1, \
             tempfile.TemporaryDirectory(prefix='rmp-45a09f0-b-', dir=work) as d2:
            out1, out2 = Path(d1) / 'build', Path(d2) / 'build'
            run_build(out1)
            run_build(out2)
            doc1, body1 = extract(out1, image, node)
            doc2, body2 = extract(out2, image, node)
            require(
                body1 == body2
                and doc1['records'] == doc2['records']
                and doc1['targets'] == doc2['targets']
                and doc1['frame'] == doc2['frame'],
                'two fresh builds differed',
            )
            doc, body = doc1, body1
            replay(image, node, doc, body)
            if args.write:
                DOC.write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
                BODY.write_bytes(body)
            saved = json.loads(DOC.read_text())
            require(
                body == BODY.read_bytes()
                and resolved_record(doc) == resolved_record(saved),
                'rebuild differs from committed evidence',
            )
            print('2 fresh offline builds identical')
    elif args.build:
        doc, body = extract(args.build, image, node)
        replay(image, node, doc, body)
        if args.write:
            DOC.write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
            BODY.write_bytes(body)
        saved = json.loads(DOC.read_text())
        require(
            body == BODY.read_bytes()
            and resolved_record(doc) == resolved_record(saved),
            'rebuild differs from committed evidence',
        )
    else:
        require(not args.write, 'use --write with --build or --rebuild')
    if args.rebuild or args.build:
        print('Fresh raw object frame', json.dumps(doc['frame'], sort_keys=True))
    doc, body = json.loads(DOC.read_text()), BODY.read_bytes()
    print(replay(image, node, doc, body))
    print('49 fields, 1807 fixed bytes, CIE/FDE/LSDA equal')
    if args.controls:
        controls(image, node, doc, body)


if __name__ == '__main__':
    main()
