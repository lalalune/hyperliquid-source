"""Static RE-010 comparison for the #115 Vec<0x2c8-byte event>::extend_trusted 0x5b6d600 over a chain of two options."""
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
TOKEN = '14extend_trusted17h'
START = 0x5B6D600
SIZE = 335
COMMON = ['+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=true', '-Aunexpected_cfgs']
GOT = {0x64DF4C0: (0x1680CAB, 'panic_in_cleanup')}
CALLS = {0x5963A10: 'do_reserve_and_handle', 0x5B1B440: 'drop_in_place$LT$core..iter..adapters..map..Map$LT$core..iter..adapters..chain..Chain',
         0x63F0A50: '_Unwind_Resume'}
GOT_KINDS = (9, 41, 42)


def rustc(lib, main, out, units=5):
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


def glob_dat(target):
    '''GOT slots filled by the dynamic linker: R_X86_64_GLOB_DAT entries of .rela.dyn and their dynsym names.'''
    sections = {s['name']: s for s in target.sections}

    def read(name):
        sec = sections[name]
        return target.read(sec['address'], sec['size'])

    symbols, strings = read('.dynsym'), read('.dynstr')
    slots = {}
    for addr, info, _ in struct.iter_unpack('<QQq', read('.rela.dyn')):
        if info & 0xFFFFFFFF == 6:
            index = struct.unpack_from('<I', symbols, 24 * (info >> 32))[0]
            slots[addr] = strings[index:strings.index(0, index)].decode()
    return slots


def bind(target, start, native, fields):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r['offset'] for r, _ in fields}, 'relocation offsets')
    dynamic = glob_dat(target)
    links = []
    for r, ref in fields:
        inst, va = decoded[r['offset']]
        row = dict(offset=r['offset'], kind=r['kind'], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if r['kind'] in GOT_KINDS:
            if va in GOT:
                dest, token = GOT[va]
                require(target.relative[va] == dest and token in ref, row)
                row['destination'] = hex(dest)
            else:
                require(dynamic.get(va) == ref, (row, dynamic.get(va)))
                row['import'] = dynamic[va]
        else:
            require(va in CALLS and CALLS[va] in ref, row)
            row['callee'] = CALLS[va]
        links.append(row)
    return links


def callers(target, start):
    sites = []
    for begin in (0x55DEA90, 0x55DEB20):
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
    def without(names):
        lib, bin_ = text, main
        for name in names:
            line = [l for l in lib.split('\n') if 'pub fn %s(' % name in l][0]
            lib = lib.replace('    \x23[inline(never)]\n' + line + '\n', '')
            bin_ = bin_.replace('    std::hint::black_box(lib::r::%s as *const ());\n' % name, '')
        require(lib != text and bin_ != main, names)
        return lib, bin_

    variants = [
        ('four codegen units in the lib crate', LIB, MAIN, 4),
        ('six codegen units in the lib crate', LIB, MAIN, 6),
        ('no Vec<Event>::push user r4', *without(['r4']), 5),
        ('no reserve users r1, r2, r3', *without(['r1', 'r2', 'r3']), 5),
        ('u32 first field in variant V8 (4-byte event tag)', text.replace('V8(i64)', 'V8(u32)'), MAIN, 5),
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
        role='event_chain_extend_trusted', symbol=name, start=START, end=START + len(native),
        target_body_sha256=sha(native), source_offset=0, source_length=len(body), source_body_sha256=sha(body),
        relocations=relocs, links=links, comparison=comparison, call_sites=sites, census=same)],
        controls=negatives)
    for fname, data in (('bodies.bin', body), ('compiled.json', (json.dumps(result, indent=2) + '\n').encode())):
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
