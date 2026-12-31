"""Static comparison of the #115 serde VecVisitor<Ipv4Addr> / VecVisitor<Key> visit_seq pair (0x58c8060, 0x58cb880)."""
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
TARGETS = {0x58C8060: 309, 0x58CB880: 297}
GOT_KINDS = (9, 41, 42)
EXPECT = {  # effective VA of a field: (token of the compiled reference, GOT destination or None)
    0x91B2F0: ('anon.', None),
    0x525CA70: ('has_next_element', None),
    0x525F3F0: ('deserialize_str', None),
    0x5AB1510: ('deserialize_enum', None),
    0x64E6130: ('grow_one', 0x5962CB0),
    0x64DF4A0: ('sdallocx', 0x635DE30),
    0x63F0A50: ('_Unwind_Resume', None),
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
        if va == 0x91B2F0:
            require(target.read(va, 12) == b'IPv4 address', 'expecting string')
            row['data'] = 'IPv4 address'
        links.append(row)
    return links


def controls(out, target):
    rows = []
    text = (PROBE / 'Cargo.toml').read_text()
    for units in (2, 5):
        probe = out / ('probe_cgu%d' % units)
        shutil.rmtree(probe, ignore_errors=True)
        shutil.copytree(PROBE, probe)
        new = re.sub(r'(\[profile.release.package.l\]\ncodegen-units = )\d+', r'\g<1>%d' % units, text)
        require(new != text, units)
        (probe / 'Cargo.toml').write_text(new)
        found = cargo(probe, out / ('ctl%d' % units))
        pairs = match(target, found)
        row = dict(control='%d codegen units in crate l' % units, body_bytes=sorted(len(b) for _, b, _ in found),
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
