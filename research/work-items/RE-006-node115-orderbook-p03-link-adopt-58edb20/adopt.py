"""Equal-extent build of the node 115 adopt twins 0x58edb20 (spot) / 0x58ee320 (perp): 10 of 2,033 bytes differ (not a match).

Same book.rs as record.py. Two things change: Vec<u64>::grow_one comes from an upstream crate (up.rs, pic), and the rlibs
are compiled at opt-level 2 while the final thin-LTO link stays at opt-level 3. Nothing built is run.

  adopt.py --out DIR [--write]   build twice in separate directories, compare with node 115 and with the stored files
  adopt.py --out DIR --controls  opt-level 3 rlib, and no upstream crate
  adopt.py --corrupt             every single-bit flip outside the relocation fields must change the differing offsets (or the body hash)
"""
import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

import record
from record import HERE, TOOLCHAIN, Target, census, require, sha

ADOPT = {0x58EDB20: 2033, 0x58EE320: 2033}
# Differing bytes: on the first unwind path the build computes the size (shl rsi, 3) before loading the pointer.
EXPECTED = [1976, 1977, 1978, 1979, 1980, 1981, 1982, 1985, 1986, 1987]
KEEP_UP = '\nextern crate up;\n#[used] static UPK: fn(&mut Vec<u64>, u64) = up::push;\n'


def build(out, rlib_opt='2', upstream=True):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)

    def rustc(opt, *args):
        flags = [x.replace('opt-level=3', 'opt-level=' + opt) for x in census.FLAGS]
        r = subprocess.run(['rustc', '+1.95.0', '--edition=2021', *flags, *args, '-L', 'dependency=.'],
                           capture_output=True, text=True, cwd=out)
        require(r.returncode == 0, r.stderr[-3000:])
    ver = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True, check=True).stdout.strip()
    require(ver == TOOLCHAIN, 'toolchain ' + ver)
    source, extern = (HERE / 'book.rs').read_text(), []
    if upstream:
        shutil.copy(HERE / 'up.rs', out / 'up.rs')
        rustc(rlib_opt, '--crate-name', 'up', '--crate-type=rlib', '-Crelocation-model=pic', '-Ccodegen-units=1', 'up.rs')
        source, extern = source + KEEP_UP, ['--extern', 'up=libup.rlib']
    (out / 'book.rs').write_text(source)
    rustc(rlib_opt, '--crate-name', 'book', '--crate-type=rlib', '-Crelocation-model=pie', '-Ccodegen-units=1', 'book.rs',
          *extern)
    (out / 'main.rs').write_text('fn main() { std::hint::black_box(book::KEEP); }\n')
    rustc('3', '--crate-type=bin', '--extern', 'book=libbook.rlib', '-Clto=thin', '-Csave-temps', '--emit=obj,link',
          '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', 'main.rs')
    found = {}
    for path in sorted(out.glob('main.book.*.rcgu.o')):
        for sym, body, rels in census.objects(path.read_bytes()):
            m = re.search(r'_t([0-9a-f]{7})17h[0-9a-f]{16}E$', sym)
            if m and int(m.group(1), 16) in ADOPT:
                found[int(m.group(1), 16)] = (sym, bytes(body), rels)
    require(sorted(found) == sorted(ADOPT), 'adopt bodies')
    return found


def unmasked(native, body, rels):
    if len(native) != len(body):
        return None
    masked = {i for r in rels for i in range(r['offset'], r['offset'] + r['width'])}
    return [i for i in range(len(native)) if i not in masked and native[i] != body[i]]


def audit(out, write):
    target = Target()
    first, second = build(out / 'a'), build(out / 'b')
    require(first == second, 'the two builds differ')
    print('two builds in separate directories: identical bodies and relocations')
    blob, records = bytearray(), []
    for start, size in sorted(ADOPT.items()):
        native = target.body(start)
        sym, body, rels = first[start]
        require(len(native) == size == len(body), hex(start) + ' extent')
        diff = unmasked(native, body, rels)
        print(hex(start), 'target', len(native), 'built', len(body), 'relocations', len(rels), 'unmasked differing bytes', len(diff))
        require(diff == EXPECTED, hex(start) + ' differing offsets ' + repr(diff))
        records.append(dict(start=start, end=start + size, symbol=record.census.plain(sym), source_offset=len(blob),
                            source_length=len(body), source_body_sha256=sha(body), target_body_sha256=sha(native),
                            comparison_mode='offset-aligned', unmasked_equal=False, differing_unmasked_offsets=diff,
                            instruction_alignment=record.shape(body, native, start),
                            relocations=[dict(offset=r['offset'], width=r['width'], kind=r['kind'], addend=r['addend'],
                                              symbol=r['symbol']) for r in rels]))
        blob += body
    result = dict(target_sha256=sha(target.data), toolchain=TOOLCHAIN, records=records)
    for name, data in (('adopt.bin', bytes(blob)), ('adopt.json', (json.dumps(result, indent=1) + '\n').encode())):
        if write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
        print(name, sha(data))


def controls(out):
    target = Target()
    for name, kwargs in (('rlib opt-level 3', dict(rlib_opt='3')), ('no upstream crate', dict(upstream=False))):
        found = build(out / 'c', **kwargs)
        for start in sorted(ADOPT):
            _, body, rels = found[start]
            diff = unmasked(target.body(start), body, rels)
            print('control', name, hex(start), 'built', len(body), 'extent differs' if diff is None else len(diff))
            require(diff is None, 'control unexpectedly has the target extent')


def corrupt():
    target, data = Target(), json.loads((HERE / 'adopt.json').read_text())
    blob, flips = (HERE / 'adopt.bin').read_bytes(), 0
    for rec in data['records']:
        native = target.body(rec['start'])
        body = bytearray(blob[rec['source_offset']:rec['source_offset'] + rec['source_length']])
        masked = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + r['width'])}
        require(unmasked(native, body, rec['relocations']) == EXPECTED, 'stored body')
        want = sha(bytes(body))
        for i in range(len(body)):
            if i in masked:
                continue
            for bit in range(8):
                body[i] ^= 1 << bit
                got = unmasked(native, body, rec['relocations'])
                body[i] ^= 1 << bit
                # A flip at an already differing offset is caught by the pinned body hash instead.
                require(got != EXPECTED or i in EXPECTED, 'missed flip')
                flips += 1
        require(sha(bytes(body)) == want == rec['source_body_sha256'], 'body restored')
    print('corruption control: %d single-bit flips outside relocation fields, all detected' % flips)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--corrupt', action='store_true')
    args = parser.parse_args()
    if args.corrupt:
        corrupt()
    elif args.controls:
        controls(args.out.resolve())
    else:
        audit(args.out.resolve(), args.write)
