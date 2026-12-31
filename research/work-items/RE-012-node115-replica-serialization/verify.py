"""RE-012. Bound the typed replica serializer, error cleanup and Debug table."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE.parent / 'RE-012-node115-artifact-and-stream-msg'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


cli = module('result_boundaries', HERE.parent / 'RE-012-node115-cli-result-boundaries/verify.py')
archive = module('archive_replica', ARCHIVE / 'compare_replicas.py')
require, read, digest = cli.require, cli.read, cli.digest
WRITER, DROP, DEBUG = 0x4e09ab0, 0x4df4c50, 0x4e00bf0
ERROR = 'rmp_serde..encode..Error'
DEBUG_NAME = ERROR + '$u20$as$u20$core..fmt..Debug'
DROP_NAME = 'drop_in_place$LT$' + ERROR
LITERAL = b'called `Result::unwrap()` on an `Err` value'
WRITER_OPERANDS = {
    70: (4, 0x4d6d890), 115: (9, 0x64df480), 173: (9, 0x64df490), 207: (9, 0x64df4a0),
    229: (2, 0x9171f2), 236: (2, 0x649cc58), 243: (2, 0x649cee0), 259: (9, 0x64df6a0),
    274: (4, DROP), 282: (9, 0x64df4c0), 323: (9, 0x64df4a0), 331: (4, 0x63f0a50),
}
WRITER_HELPERS = {
    70: 'ReplicaMessage', 115: '_rjem_malloc', 173: 'handle_alloc_error',
    207: '_rjem_sdallocx', 259: 'unwrap_failed', 274: DROP_NAME, 282: 'panic_in_cleanup',
    323: '_rjem_sdallocx', 331: '_Unwind_Resume',
}
POINTERS = {
    0x64eb2d0: WRITER, 0x64df480: 0x6355830, 0x64df490: 0x141e251,
    0x64df4a0: 0x635de30, 0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab,
    0x649cc58: DROP, 0x649cc70: DEBUG, 0x6407910: 0x1686bd0,
    0x6407918: 0x1686b70, 0x6407920: 0x168aa10,
}
JUMP_TABLE = 0x91589c
PAD = 0x64078f8
NAMES = {82: (0x917363, b'InvalidValueWrite'), 181: (0x917393, b'Syntax'),
         284: (0x450210, b'InvalidDataModel'), 378: (0x917381, b'DepthLimitExceeded'),
         403: (0x917374, b'UnknownLength')}
CORE = {121: (0x46e7c4, b'('), 220: (0x46e7c4, b'('), 323: (0x46e7c4, b'('),
        429: (0x46e7c5, b'(\n'), 531: (0x46e7c5, b'(\n'), 630: (0x46e7c5, b'(\n'),
        741: (0x46e7c2, b',\n'), 767: (0x46e84d, b')')}
DEBUG_CALLS = {153: 0x57d0ec0, 252: 0x4f0d8d0, 355: 0x5615af0,
               519: 0x4f0d8d0, 621: 0x5615af0, 720: 0x57d0ec0}


def named(objects, token):
    (obj, name, code), = [(o, n, b) for o in objects for ns, b, _ in o.funcs for n in ns if token in n]
    return obj, name, code


def evidence(im):
    require(__debug__, 'run without -O for the archived checks')
    old = archive.check_capture()
    require(old['target_sha256'] == cli.SHA256, 'prior target')
    rel = im.relative()
    for slot, dst in POINTERS.items():
        require(rel[slot] == dst, f'pointer at {slot:#x}')
    caller = read(im, 0x5a6ef3b, 6)
    require(caller[:2] == b'\xff\x15' and cli.rel32(caller, 0x5a6ef3b, 2) == 0x64eb2d0, 'producer')
    loc = im.location(0x649cee0, rel)
    require(loc == ('node/src/stream_msg.rs', 43, 48), 'unwrap site')
    require(read(im, 0x9171f2, 43) == LITERAL, 'unwrap literal')
    require(struct.unpack('<QQ', read(im, 0x649cc60, 16)) == (24, 8), 'error layout')
    jump = read(im, 0x63f0a50, 6)
    require(jump[:2] == b'\xff\x25' and cli.imported(
        im, cli.rel32(jump, 0x63f0a50, 2), '.rela.plt', 7) == '_Unwind_Resume', 'unwind')
    fdes = []
    for start in [0x5a6e1e0, 0x4d6d890, 0x4df4820, *sorted(set(DEBUG_CALLS.values()))]:
        _, end = im.exact_fde(start)
        fdes.append(dict(va=hex(start), end=hex(end), offset=im.offset(start),
                         sha256=digest(read(im, start, end-start))))
    return dict(envelope=old, caller_bytes=read(im, 0x5a6ef33, 25).hex(), location=loc,
                pointers={hex(k): hex(v) for k,v in POINTERS.items()}, fdes=fdes)


def stream(im, folder):
    objects = [cli.Object(f.read_bytes()) for f in folder.glob('probe.probe.*.rcgu.o')]
    obj, name, _ = named(objects, '14encode_replica')
    writer = cli.compare_one(im, obj, name, WRITER, WRITER_OPERANDS, WRITER_HELPERS)
    _, _, refs = obj.function(name)
    require(obj.data[refs[229][3]] == LITERAL, 'source panic')
    loc = refs[243][3]
    length, line, col = struct.unpack_from('<QII', obj.data[loc], 8)
    kind, disp, _, section, value = obj.refs(loc)[0]
    path = obj.data[section][value+disp:value+disp+length].decode()
    require(kind == 1 and path.endswith('src/stream_msg/replica.rs'), 'source location')
    writer[0]['source_location'] = [path, line, col]
    table = refs[236][3]
    require(obj.data[table][8:24] == read(im, 0x649cc60, 16), 'table layout')
    pointers = obj.refs(table)
    require(sorted(pointers) == [0, 24] and all(
        k == 1 and d == v == 0 for k,d,_,_,v in pointers.values()), 'Debug table slots')
    require(pointers[0][2] == refs[274][2] and DEBUG_NAME in pointers[24][2], 'Debug and drop')
    drop = cli.compare_one(im, obj, DROP_NAME, DROP, {49: (4, 0x4df4820), 66: (9, 0x64df4a0)},
                           {49: 'drop_in_place$LT$std..io..error..Error', 66: '_rjem_sdallocx'})
    io_ref = obj.function(DROP_NAME)[2][49][2].removeprefix('.text.')
    gaps = {}
    for sym, pc in [(refs[70][2].removeprefix('.text.'), 0x4d6d890),
                    (pointers[24][2].removeprefix('.text.'), DEBUG), (io_ref, 0x4df4820)]:
        _, symbol, code = named(objects, sym)
        size = im.exact_fde(pc)[1] - pc
        gaps[hex(pc)] = dict(source_bytes=len(code), target_bytes=size, symbol=symbol, raw=code.hex())
    return writer, drop, gaps


def formatter(im, folder):
    objects = [cli.Object(f.read_bytes()) for f in folder.glob('format.format.*.rcgu.o')]
    core = cli.Object(next(folder.glob('format.core-*.rcgu.o')).read_bytes())
    obj, symbol, _ = named(objects, DEBUG_NAME)
    _, _, refs = obj.function(symbol)
    pad = (499, 601, 700)
    dest = {46: (2, JUMP_TABLE)}
    dest.update({off: (2, va) for off,(va,_) in (NAMES | CORE).items()})
    dest.update({off: (2, PAD) for off in pad})
    dest.update({off: (4, va) for off,va in DEBUG_CALLS.items()})
    helpers = {off: 'anon.' for off in [*CORE, *pad]}
    helpers.update({off: 'fmt..Debug' for off in DEBUG_CALLS})
    record = cli.compare_one(im, obj, symbol, DEBUG, dict(sorted(dest.items())), helpers)
    for off,(va, text) in (NAMES | CORE).items():
        _, _, label, section, index = refs[off]
        if off in CORE:
            (_, section, index), = [r for r in core.symbols if r[0] == label]
            data = core.data[section]
        else:
            data = obj.data[section]
        require(data[index:] == text == read(im, va, len(text)), 'Debug label or punctuation')
    require(len({refs[i][2] for i in pad}) == 1, 'pretty formatting uses one Write table')
    (_, sec, value), = [r for r in core.symbols if r[0] == refs[499][2]]
    require(not value and core.data[sec] == read(im, PAD, 48), 'PadAdapter vtable')
    pad_refs = core.refs(sec)
    require(sorted(pad_refs) == [24, 32, 40], 'PadAdapter slots')
    for i, method in zip([24, 32, 40], ['write_str', 'write_char', 'write_fmt']):
        k, d, name, _, v = pad_refs[i]
        require(k == 1 and d == v == 0 and 'PadAdapter' in name and method in name, 'Write method')
    rec = record[0]
    rec['source_pad'] = [pad_refs[i][2] for i in sorted(pad_refs)]
    rec['debug_calls'] = {}
    for off, pc in DEBUG_CALLS.items():
        _, label, source = named(objects, refs[off][2])
        length = im.exact_fde(pc)[1]-pc
        info = dict(label=label, source_bytes=len(source), target_bytes=length, raw=source.hex())
        require(rec['debug_calls'].setdefault(hex(pc), info) == info, 'same Debug callee')
    jumps = obj.refs(refs[46][3])
    require(sorted(jumps) == list(range(0,20,4)), 'five-way Debug table')
    offsets = []
    for pos, (kind, add, label, _, value) in sorted(jumps.items()):
        require(kind == 2 and label == '.text.'+symbol and not value, 'Debug switch relocation')
        offsets.append(add-pos)
    expected = struct.pack('<5i', *(DEBUG+x-JUMP_TABLE for x in offsets))
    table = read(im, JUMP_TABLE, 20)
    require(table == expected, 'linked Debug jump table')
    rec['debug_arms'] = [hex(DEBUG+x) for x in offsets]
    rec['table'] = table.hex()
    return record


def frames(raw):
    expected = json.loads((ARCHIVE / 'replica-results.json').read_text())['comparison']
    offset = count = total = 0
    while offset < len(raw):
        require(offset+4 <= len(raw), 'truncated prefix')
        length, = struct.unpack_from('<I', raw, offset)
        offset += 4
        require(length and offset+length <= len(raw), 'truncated or empty message')
        require(raw[offset:offset+12] == b'\x83\xaaabci_block', 'wrong leading map')
        offset += length
        count += 1
        total += length
    require(count == expected['complete_records'] and total == expected['encoded_bytes'], 'frame counts')
    require(digest(raw) == expected['framed_stream_sha256'], 'typed encoder output')
    return expected


def evaluate(im, folder):
    writer, drop, gaps = stream(im, folder / 'stream-cgus')
    debug = formatter(im, folder / 'error-cgus')
    require(debug[0]['symbol'] == gaps[hex(DEBUG)]['symbol'], 'independent Debug root')
    rows, output = [], bytearray()
    for row, body in (writer, drop, debug):
        row['source_offset'] = len(output)
        output.extend(body)
        rows.append(row)
    raw = (folder / 'frames.bin').read_bytes()
    reference = frames(raw)
    for bad in (raw[:-1], raw[:4]+b'\x82'+raw[5:], raw[:-1]+bytes([raw[-1]^1]), raw+b'\0'):
        try:
            frames(bad)
        except ValueError:
            continue
        raise AssertionError('accepted corrupted stream')
    return dict(records=rows, integrated_gaps=gaps, frame_comparison=reference,
                frame_controls=4), bytes(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    one, two = args.dirs
    for sub in ['stream-cgus', 'error-cgus', 'frames.bin']:
        require(not (one/sub).samefile(two/sub), 'independent builds')
    im = cli.load_image()
    proof = evidence(im)
    result, output = evaluate(im, one)
    require((result, output) == evaluate(im, two), 'rebuild drift')
    doc = dict(target_sha256=cli.SHA256, **result, **proof)
    for file, text in [('records.json', json.dumps(doc, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', output.hex()+'\n')]:
        if args.write:
            (HERE / file).write_text(text)
        require((HERE / file).read_text() == text, f'drift {file}')
    print(cli.SHA256, result['frame_comparison'])
    for row in result['records']:
        summary = {k: v for k,v in row['comparison'].items() if not k.endswith('offsets')}
        print(hex(row['start']), summary)
    print('Two builds,', len(output), 'byte mutations and four corrupted streams checked')


if __name__ == '__main__':
    main()
