#!/usr/bin/env python3
"""Compile the #115 Vec reduction and check every compiler field without running it."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_HASH = '967c59dd4814cf96820699f72c21f3f70846700527fc639572aaf10059755495'
START, END = 0x231ab80, 0x231ad72
KEY = 'node115-i3920-registry-collect-231ab80'
BASE = 'research/work-items/RE-007-node115-dex-registry-identity-batch-'
BINDINGS = 'RE-002-node115-btree-clone-link/linked-comparison.json'
SCOPE = '94143f37725109f92c262ed2cf5e59bce7498c01bcc1502d7b9afe439a4e9f49'
PINS = {
    BASE+'1/collect.bin': '470c5d2c0d0758d4f52665eebdc71fa356ecd85663b150ee36616df74f06dd0b',
    BASE+'1/collect.json': '331bbda06dc12c70c029ee1eebe88d75c8c2d0cf02dd313e0d3d0131689c9cf2',
    BASE+'1/reduce.rs': '6e36da391415558599ee4f6411ea3636c51e345e6b0d48df5e55abce918ef559',
    BASE+'1/annotation.rs': '1b6c2134776d03f883a01fbb0184c9373de9fddc3b10a1a3b3d52e8df6fb4778',
    BASE+'2/Cargo.toml': '7d2e2bc39d4e273a1856ed80a8881a9abc6ab8687070abf29111dcaccf940785',
    BASE+'2/Cargo.lock': '6859ead6e54f778d814c2ad7d24f37e13b4c5447fd091ad44080d9e04d847c7a',
    'src/dex-registry/Cargo.lock': 'fe758caffc782378ca62f3725e995f98081360a55899b9bd7761cc9920d477ea',
    'src/dex-registry/src/scan.rs': '1e4c315f4b5dac0cbe48b1884937386095dff566b52eeeb69dc1a33222d66b4a',
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(args):
    rust = ['rustc', '+1.95.0']
    version = subprocess.check_output(rust + ['-Vv'], text=True)
    require('59807616e1fa2540724bfbac14d7976d7e4a3860' in version and
            'host: x86_64-unknown-linux-gnu' in version, version)
    for k, h in PINS.items():
        require(digest((args.source / k).read_bytes()) == h, k)
    prior = args.source / (BASE+'1')
    root = args.build.resolve()
    for manifest, out, extra in [('src/dex-registry', root, []),
                                 (BASE+'2', root/'stage', ['-p', 'tikv-jemallocator'])]:
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline',
                        '-j3', '--manifest-path', args.source/manifest/'Cargo.toml',
                        '--target-dir', out, *extra], check=True)
    deps = root/'stage/release/deps'
    allocator, = sorted(deps.glob('libtikv_jemallocator-*.rlib'))
    cache = Path(os.environ.get('CARGO_HOME', Path.home()/'.cargo'))/'registry/cache'
    crate = next(p for p in sorted(cache.glob('*/scopeguard-1.2.0.crate'))
                 if digest(p.read_bytes()) == SCOPE)
    with tarfile.open(crate) as archive:
        guard = archive.extractfile('scopeguard-1.2.0/src/lib.rs').read()
    require(digest(guard) == '3fb8bba1227724954c01cf98ec984bcf49ee74624faa74eb1bcea9018682751c',
            'scopeguard lib.rs')
    subprocess.run(rust + ['--edition=2015', '--crate-name', 'scopeguard', '--crate-type=rlib',
                           '-O', '--cfg', 'feature="use_std"', '--out-dir', root, '-'],
                   input=guard, check=True)
    samples = {}
    for tag, n in [('prior', 491), ('whole', 504), ('keep_first', 341), ('array', 498),
                   ('ordered', 498)]:
        folder = root/'object'/tag
        folder.mkdir(parents=True, exist_ok=True)
        path, flags = HERE/'row.rs', ['--extern', f'scopeguard={root}/libscopeguard.rlib']
        if tag == 'prior':
            path = prior/'reduce.rs'
            flags = ['--extern', f'dex_registry={root}/release/libdex_registry.rlib',
                     '-L', f'dependency={root}/release/deps']
        elif tag != 'ordered':
            flags += ['--cfg', tag]
        subprocess.run(rust + ['--edition=2021', '-O', '-C', 'overflow-checks=yes',
                               '-C', 'relocation-model=pie', '-C', 'codegen-units=4',
                               *flags, '--extern', f'tikv_jemallocator={allocator}',
                               '-L', f'dependency={deps}', '--out-dir', folder,
                               '--emit=obj', path.name], cwd=path.parent, check=True)
        samples[tag] = extract(folder, n)
    return samples


def extract(folder, n):
    matches = []
    for obj in sorted(folder.glob('*.o')):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        symbols = elf.get_section_by_name('.symtab')
        for sym in symbols.iter_symbols():
            if '8dedup_by17h' not in sym.name or sym['st_size'] != n:
                continue
            sec = elf.get_section(sym['st_shndx'])
            body = sec.data()
            require(sym['st_value'] == 0 and len(body) == n, 'symbol extent')
            rel, = [s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA'
                    and s['sh_info'] == sym['st_shndx']]
            refs = []
            for r in rel.iter_relocations():
                name = symbols.get_symbol(r['r_info_sym']).name
                off = r['r_offset']
                require((r['r_info_type'], r['r_addend']) == (9, -4) and
                        body[off-2:off+4] == bytes.fromhex('ff1500000000'), 'compiler call')
                refs.append(dict(name=name, offset=off, kind=9, addend=-4))
            require([f['name'] for f in refs] == ['bcmp', '_rjem_sdallocx', '_rjem_sdallocx']*2,
                    'call order')
            matches.append((sym.name, body, refs))
    found, = matches
    return found

def inspect(args):
    anchor = (args.prior/BINDINGS).read_bytes()
    require(digest(anchor) == '8a15d1c1ed32bfd31d350f0553c403513cc687585ad6453601951e42ba739ee3',
            'allocator binding')
    sd = json.loads(anchor)['fixed_bindings']['_rjem_sdallocx']
    image = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(image) == NODE, 'node #115 identity')
    elf = ELFFile(io.BytesIO(image))
    symbols = elf.get_section_by_name('.dynsym')
    bcmp = []
    relative = []
    for off, info, addend in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
        if (info & 0xffffffff) == 6 and symbols.get_symbol(info >> 32).name == 'bcmp':
            bcmp.append((off, addend))
        if off == sd:
            relative.append((off, info, addend))
    require(bcmp == [(0x64df9f8, 0)] and relative == [(0x64df4a0, 8, 0x635de30)],
            'bcmp GLOB_DAT or sdallocx RELATIVE')
    slots = {'bcmp': bcmp[0][0], '_rjem_sdallocx': sd}
    prev = args.source/(BASE+'1')
    old = json.loads((prev/'collect.json').read_bytes())
    gap = old['unmatched_extent']
    caller, = [r for r in old['records'] if r['start'] == 0x2cf9fd0]
    expected = {START: END, caller['start']: caller['start']+514}
    frames = [f for f in eh_frame_records(image)[1] if f['start'] in expected]
    require(len(frames) == len(expected) and {f['start']: f['end'] for f in frames} == expected,
            'FDE extents')
    text = elf.get_section_by_name('.text')
    base = text['sh_offset'] - text['sh_addr']
    raw = image[base+caller['start']:base+caller['end']]
    require(digest(raw) == caller['target_body_sha256'] and raw[239] == 0xe8 and
            caller['start'] + 244 + struct.unpack_from('<i', raw, 240)[0] == START, 'peer call')
    target = image[base+START:base+END]
    require(digest(target) == TARGET_HASH == gap['target_body_sha256'], 'target body')
    rejection = (prev/'collect.bin').read_bytes()[gap['source_offset']:]
    return slots, target, frames, gap, rejection


def bind(body, refs, slots):
    linked = bytearray(body)
    fields = []
    for f in refs:
        j = f['offset']
        slot = slots[f['name']]
        struct.pack_into('<i', linked, j, slot + f['addend'] - (START+j))
        fields.append(dict(f, basis='direct', destination=slot, role='GOT'))
    return bytes(linked), fields


def exact(body, target):
    return len(body) == END-START and body == target and digest(body) == TARGET_HASH

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--source', type=Path, default=ROOT)
    parser.add_argument('--prior', type=Path, default=HERE.parent)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    samples = build(args)
    slots, target, frames, gap, rejection = inspect(args)
    _, earlier, refs = samples['prior']
    require(earlier == rejection and digest(earlier) == gap['source_body_sha256'] and
            gap['object_relocations'] == [dict(offset=f['offset'], width=4, type=f['kind'],
                                                addend=f['addend']) for f in refs], 'old candidate')
    symbol, obj, refs = samples['ordered']
    linked, fields = bind(obj, refs, slots)
    require(exact(linked, target), 'linked candidate')
    require(samples['array'][1:] == (obj, refs), 'alternate type projection')
    different = [i for i, (x, y) in enumerate(zip(obj, target)) if x != y]
    require(different == [f['offset']+j for f in fields for j in range(4)], 'compiler fields')
    negatives = []
    for i in [0, 0x89, len(obj)-1, *(f['offset'] for f in fields)]:
        broken = bytearray(obj)
        if i in {f['offset'] for f in fields}:
            shifted = [dict(f, addend=f['addend']+8) if f['offset'] == i else f for f in refs]
            corrupt, _ = bind(obj, shifted, slots)
            kind = 'slot + 8'
        else:
            broken[i] ^= 1
            corrupt, _ = bind(broken, refs, slots)
            kind = 'opcode xor 1'
        require(not exact(corrupt, target), kind)
        negatives.append(dict(mutation=kind, offset=i, sha256=digest(corrupt)))
    cases, archive = [], bytearray()
    for tag, (name, data, rels) in samples.items():
        if tag == 'ordered':
            continue
        result, applied = bind(data, rels, slots)
        match = exact(result, target)
        require(match == (tag == 'array'), tag)
        cases.append(dict(tag=tag, symbol=name, offset=len(archive), length=len(data), fields=applied,
                          sha256=digest(data), linked_sha256=digest(result), exact=match))
        archive.extend(data)
    record = dict(id=KEY, census_id=KEY, dependency='rust-alloc', symbol=symbol,
                  start=START, end=END, length=len(obj), offset=0, fields=fields,
                  compiler_sha256=digest(obj), linked_sha256=digest(linked),
                  target_body_sha256=TARGET_HASH, sha256=digest(linked),
                  before_raw_equal_bytes=len(obj)-len(different),
                  after_raw_equal_bytes=len(linked), raw_difference_offsets=different)
    report = dict(target_sha256=NODE, records=[record], frames=frames, controls=negatives,
                  prior_candidate=gap, alternatives=cases, compiler_inputs=PINS, scopeguard=SCOPE,
                  row_source_sha256=digest((HERE/'row.rs').read_bytes()))
    outputs = {'compiler-code.bin': obj, 'linked-code.bin': linked, 'alternatives.bin': archive,
               'linked-comparison.json': (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()}
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():
        if args.output:
            (args.output/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
        print(name, len(data), digest(data))
    print(NODE, KEY, len(fields), 'direct fields', len(different), 'raw differences',
          len(linked), 'exact bytes', len(negatives), 'mutations rejected')
    print('Independent compiler controls', [(x['tag'], x['length'], x['exact']) for x in cases])


if __name__ == '__main__':
    main()
