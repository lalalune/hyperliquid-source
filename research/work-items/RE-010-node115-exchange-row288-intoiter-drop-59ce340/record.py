"""Static RE-010 comparison for the #115 vec::IntoIter drop 0x59ce340 with 0x288-byte elements."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-maintenance-identity'))
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import byte_progress
from dispatch import ROOT, LocalData, Target, compare, mutations, operands, require, sha

LIB = HERE / 'lib.rs'
MAIN = HERE / 'main.rs'
TOKEN = 'IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h'
START = 0x59CE340
SIZE = 266
COMMON = ['+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=true', '-Aunexpected_cfgs']
GOT = {0x64DF4A0: (0x635DE30, 'sdallocx')}
GOT_KINDS = (9, 41, 42)


def rustc(lib, main, out, units=2):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run(['rustc', *COMMON, '--crate-type=rlib', '--crate-name', 'lib', '-Ccodegen-units=%d' % units,
                    '--out-dir', out, lib], cwd=ROOT, check=True, capture_output=True)
    subprocess.run(['rustc', *COMMON, '--crate-type=bin', '--crate-name', 'main', '-Clto=thin', '-Csave-temps',
                    '-L', out, '--extern', 'lib=%s' % (out / 'liblib.rlib'),
                    '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '--out-dir', out, main],
                   cwd=ROOT, check=True, capture_output=True)
    found = []
    for file in sorted(out.glob('main.lib.lib.*.rcgu.o.rcgu.o')):
        obj = LocalData(file.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or TOKEN not in name_at(off) or not size:
                continue
            name = name_at(off)
            require(value == 0 and size == obj.secs[idx]['size'], name)
            fields = []
            for i, section in enumerate(obj.secs):
                if section['type'] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack('<QQq', obj.read(i)):
                    o, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]['name']
                    require(rinfo & 0xFFFFFFFF in (4, *GOT_KINDS) and add == -4, (pos, ref))
                    fields.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref))
            found.append((name, obj.read(idx), sorted(fields, key=lambda f: f[0]['offset'])))
    return found


def bind(target, start, native, fields):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r['offset'] for r, _ in fields}, 'relocation offsets')
    links = []
    for r, ref in fields:
        inst, va = decoded[r['offset']]
        row = dict(offset=r['offset'], kind=r['kind'], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        require(r['kind'] in GOT_KINDS, row)
        dest, token = GOT[va]
        require(target.relative[va] == dest and token in ref, row)
        row['destination'] = hex(dest)
        links.append(row)
    return links


def callers(target, start):
    sites = []
    for begin in (0x5551D00, 0x5552CC0, 0x5B018A0, 0x5B03040):
        body = target.body(begin)
        for off, (inst, va) in operands(target.disassemble(begin, body), begin, begin + len(body)).items():
            if va == start and inst.mnemonic == 'call':
                sites.append(dict(function=hex(begin), site=hex(inst.address)))
    return sites


def qualified(found, native):
    return [len(b) for _, b, _ in found], any(
        len(b) == SIZE and compare(b, native, [f for f, _ in fl])['relocation_qualified'] for _, b, fl in found)


def controls(out, native):
    rows = []
    text = LIB.read_text()
    main = MAIN.read_text()
    cut = text.index('pub mod b {')
    variants = [
        ('three codegen units in the lib crate', LIB, MAIN, 3),
        ('one codegen unit in the lib crate', LIB, MAIN, 1),
        ('no extra users b and c of the element drop', text[:cut],
         main.replace('    std::hint::black_box(lib::b::consume as *const ());\n', '')
             .replace('    std::hint::black_box(lib::c::consume as *const ());\n', ''), 2),
        ('Option<Vec<[u8; 32]>> niche not hidden by UnsafeCell',
         text.replace('type OV = UnsafeCell<Option<Vec<B32>>>;', 'type OV = Option<Vec<B32>>;')
             .replace('const _: () = assert!(std::mem::size_of::<Row>() == 0x288);\n', ''), MAIN, 2),
    ]
    for n, (label, lib, main_src, units) in enumerate(variants):
        if isinstance(lib, str):
            path = out / ('control%d_lib.rs' % n)
            path.write_text(lib)
            lib = path
        if isinstance(main_src, str):
            path = out / ('control%d_main.rs' % n)
            path.write_text(main_src)
            main_src = path
        sizes, qual = qualified(rustc(lib, main_src, out / ('ctl%d' % n), units), native)
        rows.append(dict(control=label, body_bytes=sorted(sizes), relocation_qualified=qual))
        print('control', label, sorted(sizes), 'relocation_qualified', qual)
        require(not qual, label)
    return rows


def census(target, body, relocs):
    import elf_index
    _, ents = elf_index.unwind_index(target.data)
    hits = []
    for e in ents:
        s = e['start']
        native = target.body(s)
        if len(native) == SIZE and compare(body, native, relocs)['relocation_qualified']:
            hits.append(hex(s))
    return hits


def audit(out, write):
    target = Target()
    print('node #115', sha(target.data))
    found = rustc(LIB, MAIN, out / 'main')
    require(len(found) == 1, [n for n, _, _ in found])
    (name, body, fields), = found
    native = target.body(START)
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(hex(START), name, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    require(len(body) == len(native) == SIZE and comparison['relocation_qualified'], 'not relocation qualified')
    mutations(target, START, body, native, relocs)
    print('opcode mutation rejected, destination mutation detected')
    links = bind(target, START, native, fields)
    sites = callers(target, START)
    print(len(links), 'relocation destinations bound; call sites:', [s['site'] for s in sites])
    same = census(target, body, relocs)
    print('FDEs of %d B relocation-qualified against the compiled body:' % SIZE, same)
    negatives = controls(out, native)
    result = dict(target_sha256=sha(target.data), records=[dict(
        role='row288_into_iter_drop', symbol=name, start=START, end=START + len(native),
        target_body_sha256=sha(native), source_offset=0, source_length=len(body), source_body_sha256=sha(body),
        relocations=relocs, links=links, comparison=comparison, call_sites=sites, census=same)],
        controls=negatives)
    for fname, data in (('bodies.bin', body), ('compiled.json', (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
