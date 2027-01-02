"""RE-005 #3912. Replay the three JSON evmRawTx calls and the unlinked value writer."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
import evm_json_bytes_writer_115 as evm
from byte_progress import compare, digest, require, summarize
from elf_index import sections


def packet(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent/path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


audit = packet('evm_text_audit', 'RE-005-node115-reuse-callee-audit/audit.py')
alt = packet('evm_text_elf', 'RE-010-alt-action-serializers/rebuild.py')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EDGES = [(0x2bc95f0, 0x29aaed0, 0x25ce7e0),
         (0x36aef70, 0x44b0f90, 0x467f1e0),
         (0x4d81e00, 0x4f08800, 0x50b45f0)]
CANONICAL = EDGES[0][2]
CONTROL = '3feec818acf185ca4e0f03ebc2a0901bb4a476d414e0ab066a3e1d27a8697672'
BODY = '3cce64a54a6e632ac8e347f14686fd082441817f95054fd39e2964210dc5006b'


def read_object(folder):
    objs = list(folder.glob('evm_json.evm_json.*.rcgu.o'))
    require(len(objs) == 1, 'expected one evm_json object, got %d' % len(objs))
    obj = objs[0]
    (name, body, refs), = [r for r in alt.read_object(obj)[0] if alt.short(r[0]) == '_ZN8evm_json4text']
    require(all(k == 'symbol' for _, (k, _) in refs), 'non-symbol field')
    return dict(symbol=alt.short(name), body=body.hex(),
                fields=[f for f, _ in refs], symbols=[alt.short(v) for _, (_, v) in refs])


def compiler(folder):
    first, second, control = [read_object(folder/k) for k in ('first', 'second', 'control')]
    require(first == second, 'two compiler outputs differ')
    return dict(writer=first, control=control)


def validate(obj, control=False):
    body = bytes.fromhex(obj['body'])
    require(digest(body) == (CONTROL if control else BODY), 'compiler hash')
    offsets = (24 if control else 27, 75, 129, 163, 193, 223, 231)
    require(obj['fields'] == [dict(offset=o, addend=-4, width=4, kind=9 if o in (129, 223) else 4)
                              for o in offsets], 'compiler fields')
    require(all(body[o:o+4] == bytes(4) for o in offsets), 'placed operand')
    reserve = 'unlikely._ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle'
    require(obj['symbol'] == '_ZN8evm_json4text' and obj['symbols'] == [
        '_ZN8evm_json8prefixed', '_ZN10serde_json3ser27format_escaped_str_contents',
        '_rjem_sdallocx', reserve, reserve, '_rjem_sdallocx', '_Unwind_Resume'], 'unexpected symbol')
    return body


def unwind(image):
    plt = 0x63f0a50
    require(image.at(plt, 2) == b'\xff\x25', 'unwind PLT')
    slot = image.operand(plt, 2)
    def part(s):
        row = next(r for r in sec if r['name'] == s)
        return image.data[row['offset']:row['offset']+row['size']]
    sec = sections(image.data)
    (_, info, addend), = [e for e in alt.rows(part('.rela.plt')) if e[0] == slot]
    name, = struct.unpack_from('<I', part('.dynsym'), (info >> 32)*24)
    symbol = part('.dynstr')[name:].split(b'\0', 1)[0]
    require(info & 0xffffffff == 7 and addend == 0 and symbol == b'_Unwind_Resume', 'jump slot')
    return dict(plt=plt, slot=slot, symbol=symbol.decode())


def trace(img, parent, arm, writer):
    def literal(start, off, expected):
        va = img.operand(start, off)
        require(img.at(va, len(expected)) == expected, 'wrong literal')
        return [off, va, expected.decode()]

    def direct(start, off, target):
        require(img.at(start+off-1, 1) == b'\xe8' and img.operand(start, off) == target, 'direct call')

    names = [literal(parent, o, v) for o, v in (
        (6563, b'Action'), (6583, b'EvmRawTx'), (6604, b'type'), (6625, b'evmRawTx'))]
    direct(parent, 6652, arm)
    require(len(img.body(parent)) in (9713, 9714) and len(img.body(arm)) == 574, 'caller bounds')
    names += [literal(arm, 20, b'EvmRawTxAction'), literal(arm, 104, b'data')]
    # ": ", then the byte pointer, length and serializer go into RDI, RSI and RDX.
    require(img.body(arm)[163:188] == bytes.fromhex(
        '66c704303a204883c60249897610488b7b08488b73104c89fa'), 'slice arguments')
    direct(arm, 189, writer)
    require(img.masked(arm) == img.masked(EDGES[0][1]), 'different caller')
    return dict(parent=parent, arm=arm, calls=[parent+6651, arm+188], literals=names,
                caller_hashes=[digest(img.body(a)) for a in (parent, arm)])


def check_writer(img, start, obj):
    rust = validate(obj)
    target = img.body(start)
    require(len(target) == len(rust), 'writer extent')
    match = compare(rust, target, obj['fields'])
    require(match['relocation_qualified'], 'fixed byte mismatch')
    sites = [audit.site(img, start, CANONICAL, f, name)
             for f, name in zip(obj['fields'], obj['symbols'], strict=True)]
    require(all(s['result'] not in audit.FAIL for s in sites), 'different callee')
    dest = [img.operand(start, f['offset']) for f in obj['fields']]
    require(dest[2] == dest[5] == 0x64df4a0 and dest[6] == 0x63f0a50, 'cleanup targets')
    require(dest[3] == dest[4] and [len(img.body(dest[i])) for i in (0, 1, 3)] == [387, 552, 142],
            'callee extent')
    return match, sites


def analyze(img, objects):
    require(digest(img.data) == SHA, 'wrong target')
    # Repeat the existing scalar, SIMD, lookup-table and dynamic-relocation checks.
    anchor = evm.extract(img.data)
    alternative = validate(objects['control'], True)
    rows = []
    for parent, arm, start in EDGES:
        callers = trace(img, parent, arm, start)
        observed, sites = check_writer(img, start, objects['writer'])
        negative = compare(alternative, img.body(start), objects['control']['fields'])
        require(not negative['relocation_qualified'] and negative['equal_non_relocation_bytes'] == 187,
                'negative control')
        rows.append(dict(start=start, end=img.ends[start], target_body_sha256=digest(img.body(start)),
                         callers=callers, sites=sites, observed=observed, control=negative))
    return dict(target_sha256=SHA, compiler_body_sha256=BODY, anchor=anchor['fdes'],
                unwind=unwind(img), rows=rows, total=summarize([r['observed'] for r in rows]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.builds, 'regeneration requires two independent builds')
    file = HERE/'compiler.json'
    obj = compiler(args.builds) if args.builds else json.loads(file.read_bytes())
    result = analyze(audit.Image(alt.NODE.read_bytes()), obj)
    files = {'compiler.json': json.dumps(obj, indent=2)+'\n',
             'writer.hex': obj['writer']['body']+'\n',
             'comparison.json': json.dumps(result, indent=2)+'\n'}
    for name, text in files.items():
        if args.write:
            (HERE/name).write_text(text)
        require((HERE/name).read_text() == text, 'changed '+name)
    print('node115', SHA, 'fresh objects' if args.builds else 'replay')
    print('writer', BODY, 'control', CONTROL)
    for r in result['rows']:
        print(hex(r['callers']['parent']), hex(r['callers']['arm']), hex(r['start']),
              r['observed']['raw_equal_bytes'], r['observed']['equal_non_relocation_bytes'],
              'control', r['control']['equal_non_relocation_bytes'], [s['result'] for s in r['sites']])
    print(result['total'])


if __name__ == '__main__':
    main()
