"""RE-005 #3912. Link the TrailingStopOrderAction MessagePack writer from disjoint code."""
import argparse
import capstone
import copy
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-005-i3912-spot-deploy-rmp'))
import check as M

R, require = M.R, M.require
START, SIZE = 0x51a1970, 1104
HARNESS = Path('research/work-items/RE-010-i3912-action-serializers-rmp0814/harness')


def build(out, single):
    tree = ROOT / 'work/stop7-model'
    require(not out.exists() and not tree.exists(), 'use fresh output and leave work/stop7-model free')
    tree.mkdir()
    try:
        for p in (M.PKG, HARNESS):
            shutil.copytree(p, tree / p, ignore=shutil.ignore_patterns('target'))
        for src in (ROOT / 'src').iterdir():
            if src.is_dir() and src.name != M.PKG.name:
                (tree / 'src' / src.name).symlink_to(src)
        itoa = Path('research/work-items/RE-012-node115-tuple-line-writers')
        (tree / itoa).symlink_to(ROOT / itoa)
        subprocess.run(['patch', '-p1', '-i', HERE / 'candidate.patch'], cwd=tree, check=True)
        if single:
            types = tree / M.PKG / 'src/types.rs'
            types.write_text(types.read_text(encoding="utf-8").replace('Px(DecimalString),', 'Px(Text),'), encoding="utf-8")
        env = dict(os.environ, CARGO_BUILD_JOBS='5', RUSTFLAGS='-C save-temps',
                   CARGO_TARGET_DIR=str(out.resolve()), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                        '--target', R.TRIPLE, '--manifest-path', tree / HARNESS / 'Cargo.toml',
                        '--bin', 'shared', '--', '-Ccodegen-units=16'], env=env, check=True)
    finally:
        shutil.rmtree(tree)


def extract(out):
    funcs = {}
    for path in sorted((out / R.TRIPLE / 'release/deps').glob('shared-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for n, b, fields in R.read_object(path)[0]:
                funcs[n] = (path, b, fields)
    names = [n for n in funcs if '..TrailingStopOrderAction$GT$9serialize17h' in n]
    print('writer sizes', sorted(len(funcs[n][1]) for n in names))
    return funcs, names


def predict(image, funcs, fields):
    # Read tag 89 of both dispatchers. Exclude the measured FDE before searching.
    for site, dest in ((0x4d896e8, START), (0x4d86d68, 0x51a1580)):
        require(image.at(site, 1) == b'\xe8' and image.operand(site, 1) == dest, 'dispatcher')
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    refs = set()
    for ins in dis.disasm(image.body(0x51a1580), 0x51a1580):
        if ins.mnemonic == 'lea' and 'rip' in ins.op_str and ins.disp_size == 4:
            refs.add(ins.address + ins.size + ins.disp)
        if ins.mnemonic == 'call' and ins.imm_size == 4:
            refs.add(ins.operands[0].imm)
    result = []
    for f, (k, v) in fields:
        require(f['addend'] == -4 and f['width'] == 4, 'field encoding')
        if k == 'bytes':
            require(f['kind'] == 2, 'PC32')
            key = bytes.fromhex(v)
            a, = [p for p in refs if image.at(p, len(key)) == key]
            result.append(dict(offset=f['offset'], literal=key.decode(), destination=a))
        else:
            require(k == 'symbol' and f['kind'] == 4, 'PLT32')
            _, b, rel = funcs[v]
            masks = [u for u, _ in rel]
            hits = [s for s, e in image.ends.items() if s >= 0x4d00000 and e-s == len(b)
                    and R.compare(b, image.body(s), masks)['relocation_qualified']
                    and all(R.refers(image, s, u['offset'], w) is not False for u, w in rel)]
            a, = hits if len(hits) == 1 else set(hits) & refs
            result.append(dict(offset=f['offset'], symbol=R.short(v), destination=a, candidates=hits,
                               length=len(b), sha256=R.digest(b), relocations=masks,
                               comparison=R.compare(b, image.body(a), masks)))
    return result


def run(image, funcs, names):
    name, = [n for n in names if len(funcs[n][1]) == SIZE]
    obj, b, fields = funcs[name]
    require(image.ends[START] == START + SIZE and len(fields) == 25, 'FDE/fields')
    variants = [v for _, (k, v) in fields if k == 'symbol' and 'serialize_newtype_variant' in v]
    require(len(set(variants)) == len(variants) == 2, 'distinct object specializations')
    text, = [s for s in image.sections if s['name'] == '.text']
    pos = START - text['address'] + text['offset']
    hidden = copy.copy(image)
    hidden.ends = image.ends.copy()
    del hidden.ends[START]
    def redacted(fill):
        hidden.data = image.data[:pos] + bytes([fill])*SIZE + image.data[pos+SIZE:]
        return predict(hidden, funcs, fields)
    links = redacted(0)
    require(links == redacted(255), 'redaction')
    placed = bytearray(b)
    for row in links:
        off = row['offset']
        require(placed[off:off+4] == bytes(4), 'nonzero input slot')
        struct.pack_into('<i', placed, off, row['destination'] - START - off - 4)
    target = image.body(START)
    require(placed == target, 'raw comparison')
    masks = [f for f, _ in fields]
    raw = R.compare(b, target, masks)
    print(hex(START), 'unlinked', raw['raw_equal_bytes'], 'linked', len(placed), 'fields', len(links))
    require(not R.compare(bytes([b[0]^1]) + b[1:], target, masks)['relocation_qualified'], 'opcode')
    for row in links:
        off = row['offset']
        require(target[off:off+4] != struct.pack('<i', row['destination'] + 8 - START - off - 4), 'shift')
    try:
        R.compare(b[:-1], target, masks)
    except ValueError as error:
        require('extent' in str(error), 'unexpected failure')
    else:
        raise ValueError('short input accepted')
    M.unwind(image, obj, name, START)
    print('rejected opcode, short extent, 25 shifted destinations; 00/ff predictions equal')
    record = dict(start=START, end=START+SIZE, source_offset=0, source_body_sha256=R.digest(b), placed_sha256=R.digest(placed),
                  target_body_sha256=R.digest(target), symbol=R.short(name), basis='literals',
                  unlinked_sha256=R.digest(b), comparison=raw,
                  placements=links, relocations=masks)
    return record, b, placed


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('directory', type=Path)
    for option in ('build', 'single', 'write'):
        p.add_argument('--' + option, action='store_true')
    args = p.parse_args()
    print('RE-005 #3912 #115', R.SHA)
    image = R.Image(R.NODE.read_bytes())
    if args.build:
        build(args.directory, args.single)
    funcs, names = extract(args.directory)
    if args.single:
        require(1099 in [len(funcs[n][1]) for n in names] and
                all(len(funcs[n][1]) != SIZE for n in names), 'single-type control')
        sys.exit(0)
    record, original, linked = run(image, funcs, names)
    doc = dict(target_sha256=R.SHA, records=[record])
    for f, data in [('comparison.json', (json.dumps(doc, indent=1)+'\n').encode()),
                    ('unlinked.bin', original), ('bodies.bin', linked)]:
        if args.write:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)
        print(f, R.digest(data))
