"""RE-012. Compare node #115 TCP endpoints, traffic arrays and LZ4 decimal output."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
REPORTS = HERE.parent/'RE-012-node115-tcp-reports'
TASKS = HERE.parent/'RE-012-node115-report-timers'
INTEGER = HERE.parent/'RE-008-node115-consensus-referenced-helpers'
sys.path.insert(0, str(HERE.parent/'RE-012-node115-registry-keys'))
from replay import SHA256, Object, Units, compare, displacement, image, require, row, sha, stable

KEY, TRAFFIC, LZ4, U64 = 0x4781f10, 0x47775c0, 0x4776de0, 0x4779320
PORT_TABLE, COUNT_TABLE, LOCATION = 0x7e1b20, 0x7e17d6, 0x6496c90
ESCAPE, IP, RESERVE = 0x4778320, 0x4772bc0, 0x4787e90
COPY, FLOAT, SUB, ADD = 0x64df508, 0x64e13d0, 0x64df848, 0x64df520
PAIRS = ''.join(f'{i:02}' for i in range(100)).encode()
OPERANDS = {
    KEY: [0x7e1c03, 0x7e1c01, ESCAPE, IP] + [PORT_TABLE]*3 + [COPY] + [RESERVE]*8,
    TRAFFIC: [KEY, FLOAT, COPY]*2 + [RESERVE]*14,
    U64: [COUNT_TABLE]*3 + [LOCATION, SUB, LOCATION, ADD],
}
LITERALS = {0x7e1c03: b'Out', 0x7e1c01: b'In', PORT_TABLE: PAIRS, COUNT_TABLE: PAIRS}
OVERFLOW = {SUB: ('panic_const_sub_overflow', 0x1681e40), ADD: ('panic_const_add_overflow', 0x1681da0)}
ARCHIVE = '49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b'


def number(im, directory):
    # Separate multi-caller root as in RE-008. The reporting build inlines
    # integer formatting into the tuple element and lacks this symbol.
    home = Path(os.environ.get('CARGO_HOME', Path.home()/'.cargo'))
    archive = next(p for p in (home/'registry/cache').glob('*/itoa-1.0.11.crate')
                   if sha(p.read_bytes()) == ARCHIVE)
    path, line, col = im.location(LOCATION, im.relative())
    require(path.endswith('/itoa/src/lib.rs') and (line, col) == (224, 1), 'decimal source')
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        work = Path(tmp).resolve()
        src = work/'itoa-1.0.11/src'
        src.mkdir(parents=True)
        with tarfile.open(archive, 'r:gz') as package:
            for name in ('lib.rs', 'udiv128.rs'):
                item = package.getmember(f'itoa-1.0.11/src/{name}')
                require(item.isfile(), name)
                (src/name).write_bytes(package.extractfile(item).read())
        flags = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib', '-Copt-level=3',
                 '-Ccodegen-units=1', '-Coverflow-checks=yes', '-Crelocation-model=pie',
                 f'--remap-path-prefix={src.parent}={Path(path).parent.parent}']
        subprocess.run(flags+['--crate-name', 'itoa', str(src/'lib.rs'), '-o', 'libitoa.rlib'],
                       cwd=work, check=True)
        subprocess.run(flags+['--extern', 'itoa=libitoa.rlib', '--emit=obj', str(INTEGER/'integer.rs'),
                              '-o', 'integer.o'], cwd=work, check=True)
        obj = Object(work/'integer.o')
    name, section, offset, size, kind = next(s for s in obj.symbols
                                             if 'Sealed$u20$for$u20$u64$GT$5write' in s[0] and s[4] == 2)
    data = obj.data[section]
    ref = json.loads((INTEGER/'integer.json').read_text())
    require(ref['target_sha256'] == SHA256 and ref['archive_sha256'] == ARCHIVE and
            not offset and size == len(data) and sha(data) == ref['records'][0]['source_body_sha256'],
            'complete decimal symbol')
    return obj, name, section, data


def trace(im, u, directory):
    tasks = runpy.run_path(str(TASKS/'proof.py'))
    tasks['native'](im)
    vtables = tasks['vtables'](u)
    tp, cp = (vtables[tasks[task]][1] for task in ('TRAFFIC', 'LZ4'))
    writers = [u.child(f, o, 'DailyLiner10write_with') for f, o in [(tp, 266), (cp, 286), (cp, 354)]]
    traffic, lz4 = (u.child(f, 541, '11collect_seq') for f in writers[:2])
    endpoints = [u.child(f, o, 'RegistryKey$GT$9serialize') for f, offsets in
                 [(traffic, [96, 525]), (lz4, [106, 599])] for o in offsets]
    key = endpoints[0]
    require(all(f == key for f in endpoints), 'shared serializer')
    floats = [u.child(f, o, '20write_to_zmij_buffer') for f, offsets in
              [(traffic, [266, 664]), (lz4, [325, 794]), (writers[2], [829])] for o in offsets]
    require(all(f == floats[0] for f in floats), 'shared float writer')
    prior = json.loads((REPORTS/'records.json').read_text())
    previous = {r['start']: r for r in prior['records']}
    deps = {IP: u.child(key, 199, 'Ipv4Addr$GT$9serialize'),
            ESCAPE: u.child(key, 136, 'format_escaped_str_contents'), 0x5d0e4c0: floats[0]}
    for pc, f in deps.items():
        require(sha(f[3]) == previous[pc]['source_body_sha256'], 'earlier child')
    deps[RESERVE] = u.child(key, 560, 'do_reserve_and_handle')
    require(u.child(deps[IP], 537, 'format_escaped_str_contents') == deps[ESCAPE], 'escaping')
    # Check all four native count calls, distinct from the scalar tuple writer.
    calls = []
    for pc in (0x4776e7d, 0x4776ee2, 0x47770f7, 0x4777166):
        insn = im.read(pc, 5)
        require(im.fde(pc)[0] == LZ4 and insn[0] == 0xe8 and
                displacement(pc, insn, 1) == U64, 'decimal call')
        calls.append(dict(pc=pc, instruction=insn.hex(), target=im.exact_fde(U64)))
    functions = {KEY: key, TRAFFIC: traffic, U64: number(im, directory), LZ4: lz4,
                 0x4776000: u.child(writers[2], 621, '17serialize_element'),
                 0x4779470: u.child(writers[0], 477, '11collect_str')}
    require(u.child(writers[2], 636, '17serialize_element') == functions[0x4776000], 'summary pair')
    for f, o in [(writers[1], 477), (writers[2], 453)]:
        require(u.child(f, o, '11collect_str') == functions[0x4779470], 'timestamp')
    trace = dict(prior=sha((REPORTS/'records.json').read_bytes()), count_calls=calls,
                 archive=ARCHIVE, polls=[sha(f[3]) for f in (tp, cp)],
                 writers=[sha(f[3]) for f in writers], endpoint_offsets=[[96, 525], [106, 599]])
    return functions, deps, trace


def bind(im, u, functions, pc, data, rel, dest):
    off, k, a, sym = rel
    require(a == -4 and displacement(pc, data, off) == dest, f'operand at {pc+off:#x}')
    obj = functions[pc][0]
    result = dict(offset=off, symbol=stable(sym[0]), destination=dest)
    if dest in LITERALS:
        lit = LITERALS[dest]
        owner, sec, pos = u.data(obj, sym)
        require(k == 2 and owner.data[sec][pos:pos+len(lit)] == lit == im.read(dest, len(lit)), 'literal')
        result['bytes'] = lit.hex()
    elif dest == LOCATION:
        owner, sec, pos = u.data(obj, sym)
        (ptr, kind, add, ref), = owner.rela(sec)
        require(k == 2 and (ptr-pos, kind) == (0, 1), 'Location pointer')
        src, file, start = u.data(owner, ref)
        path = im.read(0x43eb44, 53)
        require(im.relative()[dest] == 0x43eb44 and src.data[file][start+add:start+add+53] == path and
                owner.data[sec][pos:pos+24] == im.read(dest, 24) == struct.pack('<QQII', 0, 53, 224, 1),
                'itoa source location')
        result.update(path_sha256=sha(path), line=224, column=1)
    elif dest in OVERFLOW:
        name, target = OVERFLOW[dest]
        require(k == 9 and sym[0].endswith(name) and im.relative()[dest] == target, name)
        result['target'] = im.exact_fde(target)
    elif dest == COPY:
        require(k == 9 and im.imports[dest] == sym[0] == 'memcpy', 'memcpy')
    else:
        target = im.relative()[dest] if dest == FLOAT else dest
        require(k == (9 if dest == FLOAT else 4) and
                u.func(obj, sym) == functions[target], 'child identity')
        result.update(target=im.exact_fde(target), source_sha256=sha(functions[target][3]))
    return result


def run(directory):
    im = image()
    u = Units(directory, 'tcp-reports')
    funcs, deps, trace_data = trace(im, u, directory)
    output = dict(target_sha256=SHA256, trace=trace_data, records=[], supporting=[], unmatched=[])
    masks, changed, offset, raw = 0, 0, 0, []
    all_funcs = {**funcs, **deps}
    for pc, fn in all_funcs.items():
        r = row(im, u, pc, fn, offset)
        if pc == U64:
            r['binary'] = 'integer.o'
        raw.append(fn[3].hex()+'\n')
        offset += len(fn[3])
        if pc not in OPERANDS:
            if pc in deps:
                require(r['comparison']['relocation_qualified'], f'helper {pc:#x}')
                output['supporting'].append(r)
            else:
                require(r['comparison'] is None, f'revisit {pc:#x}')
                output['unmatched'].append(r)
            continue
        require(r['comparison']['relocation_qualified'], f'comparison {pc:#x}')
        r['bindings'] = []
        mask = set()
        body = bytes.fromhex(r['target'])
        for rel, dest in zip(fn[0].rela(fn[2]), OPERANDS[pc], strict=True):
            r['bindings'].append(bind(im, u, all_funcs, pc, body, rel, dest))
            off = rel[0]
            mask.update(range(off, off+4))
            bad = bytearray(body)
            bad[off] ^= 1
            require(compare(fn[3], bad, r['relocations'])['relocation_qualified'], 'mask')
            try:
                bind(im, u, all_funcs, pc, bad, rel, dest)
            except ValueError:
                masks += 1
            else:
                raise ValueError('accepted redirect')
        for i in set(range(len(body)))-mask:
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(fn[3], bad, r['relocations'])['relocation_qualified'], 'mutation')
            changed += 1
        output['records'].append(r)
    output['controls'] = dict(unmasked=changed, redirects=masks)
    return output, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for name, data in [('records.json', json.dumps(report, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/name).write_text(data)
        else:
            require((HERE/name).read_text() == data, name+' changed')
    print(SHA256, report['controls'])
    for bucket in ('records', 'supporting', 'unmatched'):
        for r in report[bucket]:
            c = r['comparison']
            print(bucket, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (c['raw_equal_bytes'], c['non_relocation_bytes'],
                   c['non_relocation_difference_offsets']) if c else 'extent mismatch')
