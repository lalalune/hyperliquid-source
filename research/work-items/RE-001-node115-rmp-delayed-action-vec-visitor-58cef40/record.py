"""Static comparison of the #115 serde VecVisitor<DelayedAction> visit_seq over rmp_serde bin bytes (0x58cef40)."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-maintenance-identity'))
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from dispatch import ROOT, LocalData, Target, compare, mutations, operands, require, sha

PROBE = HERE / 'probe'
TOKEN = 'VecVisitor$LT$T$GT$$u20$as$u20$serde_core..de..Visitor$GT$9visit_seq17h'
TARGETS = {0x58CEF40: 416}
GOT_KINDS = (9, 41, 42)
EXPECT = {  # effective VA of a field: (token of the compiled reference, GOT destination or None)
    0x64DF480: ('malloc', 0x6355830),
    0x64DF498: ('handle_error', 0x141E264),
    0x649A958: ('anon.', None),
    0x64DFED0: ('Unexpected$u20$as$u20$core..fmt..Display', 0x5C4F380),
    0x57A6F70: ('$RF$T$u20$as$u20$core..fmt..Display', None),
    0x44F07A: ('anon.', None),
    0x4892290: ('rmp_serde..decode..Error$u20$as$u20$serde_core..de..Error$GT$6custom', None),
    0x64DF4A0: ('sdallocx', 0x635DE30),
    0x649CEF8: ('anon.', None),
    0x64DF520: ('panic_const_add_overflow', 0x1681DA0),
    0x59579B0: ('drop_in_place$LT$alloc..vec..Vec$LT$l..DelayedAction$GT$$GT$', None),
    0x63F0A50: ('_Unwind_Resume', None),
    0x64DF4C0: ('panic_in_cleanup', 0x1680CAB),
}


def cargo(probe, out):
    shutil.rmtree(out, ignore_errors=True)
    env = {**os.environ, 'RUSTFLAGS': '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', 'CARGO_INCREMENTAL': '0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--quiet', '--release', '--offline', '--locked', '-p', 'm',
                    '--manifest-path', probe / 'Cargo.toml', '--target-dir', out, '--', '-Csave-temps'],
                   cwd=ROOT, env=env, check=True)
    found = []
    for file in sorted((out / 'release/deps').glob('m-*.l-*.rcgu.o.rcgu.o')):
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
                    require(rinfo & 0xFFFFFFFF in (2, 4, *GOT_KINDS), (pos, ref))
                    fields.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref))
            found.append((name, obj.read(idx), sorted(fields, key=lambda f: f[0]['offset'])))
    return found


def match(target, found):
    """Pair every target FDE with the one compiled body that relocation-qualifies against it."""
    pairs = {}
    for start, size in TARGETS.items():
        native = target.body(start)
        require(len(native) == size, hex(start))
        hits = [(n, b, f) for n, b, f in found
                if len(b) == size and compare(b, native, [r for r, _ in f])['relocation_qualified']]
        pairs[start] = hits
    return pairs


def bind(target, start, native, fields):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r['offset'] for r, _ in fields}, 'relocation offsets')
    links = []
    for r, ref in fields:
        inst, va = decoded[r['offset']]
        row = dict(offset=r['offset'], kind=r['kind'], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        token, got = EXPECT[va]
        require(token in ref, row)
        if r['kind'] in GOT_KINDS:
            require(target.relative.get(va) == got, row)
            row['got_destination'] = hex(got)
        else:
            require(got is None, row)
        if va == 0x649A958:
            require(target.read(va, 24) == bytes(16) + (1).to_bytes(8, 'little'), 'ZST visitor vtable')
            fmt = target.relative[va + 0x18]
            require(fmt == 0x4D9C800, hex(fmt))
            require(target.read(0x4D9C812 - 0x45E2BC7, 20) == b'struct DelayedAction', 'expecting string')
            row['data'] = 'dyn Expected vtable of the DelayedAction visitor; expecting() at 0x4d9c800 writes "struct DelayedAction"'
        if va == 0x44F07A:
            require(target.read(va, 30) == b'\x0einvalid type: \xc0\x0b, expected \xc0\x00', 'fmt template')
            row['data'] = 'fmt template "invalid type: {}, expected {}"'
        if va == 0x649CEF8:
            ptr = target.relative[va]
            size, = struct.unpack_from('<Q', target.read(va + 8, 8))
            line, col = struct.unpack_from('<II', target.read(va + 16, 8))
            path = target.read(ptr, size).decode()
            require(path.endswith('z_vendor/serde_core/src/de/value.rs') and (line, col) == (1096, 17), path)
            row['data'] = 'Location serde_core/src/de/value.rs:1096:17'
        links.append(row)
    return links


def variant(out, name, cargo_toml=None, drop=(), replace=None):
    probe = out / name
    shutil.rmtree(probe, ignore_errors=True)
    shutil.copytree(PROBE, probe)
    if cargo_toml:
        (probe / 'Cargo.toml').write_text(cargo_toml)
    lib, main = probe / 'l/src/lib.rs', probe / 'm/src/main.rs'
    for old, new in replace or ():
        text = lib.read_text()
        require(text.count(old) == 1, old)
        lib.write_text(text.replace(old, new))
    for fn in drop:
        text = lib.read_text()
        start = text.index('\n\x23[inline(never)]\npub fn %s(' % fn)
        end = text.index('\n}\n', start) + 3
        lib.write_text(text[:start] + text[end:])
        main.write_text(main.read_text().replace('    std::hint::black_box(l::%s as *const ());\n' % fn, ''))
    return probe


def controls(out, target):
    rows = []
    text = (PROBE / 'Cargo.toml').read_text()
    cases = []
    for units in (2, 4):
        new = re.sub(r'(\[profile.release.package.l\]\ncodegen-units = )\d+', r'\g<1>%d' % units, text)
        require(new != text, units)
        cases.append(('%d codegen units in crate l' % units, dict(cargo_toml=new)))
    cases.append(('Action not recursive (Multi(Box<u64>)): element drop provably nounwind',
                  dict(replace=[('Multi(Box<Action>)', 'Multi(Box<u64>)')])))
    cases.append(('Action recursive through Vec, struct 0x148 kept with 5 trailing words',
                  dict(replace=[('Multi(Box<Action>)', 'Multi(Vec<Action>)'), ('more: [u64; 6]', 'more: [u64; 5]')])))
    for n, (label, kw) in enumerate(cases):
        probe = variant(out, 'probe%d' % n, **kw)
        found = cargo(probe, out / ('ctl%d' % n))
        pairs = match(target, found)
        row = dict(control=label, body_bytes=sorted(len(b) for _, b, _ in found),
                   relocation_qualified={hex(s): bool(h) for s, h in pairs.items()})
        print('control', row)
        require(not any(pairs.values()), row)
        rows.append(row)
    return rows


def audit(out, write):
    target = Target()
    print('node #115', sha(target.data))
    found = cargo(PROBE, out / 'main')
    pairs = match(target, found)
    records, blob = [], b''
    for start, hits in sorted(pairs.items()):
        require(len(hits) == 1, (hex(start), len(hits)))
        (name, body, fields), = hits
        native = target.body(start)
        relocs = [r for r, _ in fields]
        comparison = compare(body, native, relocs)
        print(hex(start), len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        mutations(target, start, body, native, relocs)
        print('opcode mutation rejected, destination mutation detected')
        links = bind(target, start, native, fields)
        for link in links:
            print('  field', link['offset'], link['instruction'], '->', link['effective_va'],
                  link.get('got_destination', ''), link['source_symbol'][:110])
        records.append(dict(start=start, end=start + len(native), symbol=name, target_body_sha256=sha(native),
                            source_offset=len(blob), source_length=len(body), source_body_sha256=sha(body),
                            relocations=relocs, links=links, comparison=comparison))
        blob += body
    negatives = controls(out, target)
    result = dict(target_sha256=sha(target.data), records=records, controls=negatives)
    for fname, data in (('bodies.bin', blob), ('compiled.json', (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())):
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
