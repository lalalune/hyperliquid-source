"""Static comparison of the node 115 book user sweep 0x58f9f90 and its three copies (partial, not byte-identical).

lib.rs is built as an rlib at 3 codegen units, main.rs links it with -Clto=thin -Csave-temps (rustc 1.95.0).
"""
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
from dispatch import ROOT, LocalData, Target, compare, require, sha

TARGETS = {0x58F9F90: 775, 0x58FA2A0: 775, 0x58FA5B0: 775, 0x58FA8C0: 775}
COMMON = ['+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=true', '-Aunexpected_cfgs']
TOKEN = '5sweep'


def build(out, units=3):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run(['rustc', *COMMON, '--crate-type=rlib', '--crate-name', 'lib', '-Ccodegen-units=%d' % units,
                    '--out-dir', out, HERE / 'lib.rs'], cwd=ROOT, check=True, capture_output=True)
    subprocess.run(['rustc', *COMMON, '--crate-type=bin', '--crate-name', 'main', '-Clto=thin', '-Csave-temps',
                    '-L', out, '--extern', 'lib=%s' % (out / 'liblib.rlib'),
                    '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '--out-dir', out, HERE / 'main.rs'],
                   cwd=ROOT, check=True, capture_output=True)
    found = []
    for file in sorted(out.glob('main.lib.lib.*.rcgu.o.rcgu.o')):
        obj = LocalData(file.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            name = name_at(off)
            if info & 15 != 2 or not size or TOKEN not in name:
                continue
            require(value == 0 and size == obj.secs[idx]['size'], name)
            relocs = []
            for i, section in enumerate(obj.secs):
                if section['type'] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack('<QQq', obj.read(i)):
                    o, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]['name']
                    relocs.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref))
            found.append((name, obj.read(idx), sorted(relocs, key=lambda r: r[0]['offset'])))
    return found


def audit(out, write):
    target = Target()
    print('node 115', sha(target.data))
    found = build(out / 'main')
    require(len(found) == 1, 'one sweep body')
    (name, body, relocs), = found
    fields = [r for r, _ in relocs]
    records = []
    for start, size in sorted(TARGETS.items()):
        native = target.body(start)
        require(len(native) == size, hex(start))
        comparison = compare(body, native, fields)
        print(hex(start), len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        records.append(dict(start=start, end=start + len(native), symbol=name, target_body_sha256=sha(native),
                            source_offset=0, source_length=len(body), source_body_sha256=sha(body),
                            relocations=fields, relocation_symbols=[ref for _, ref in relocs],
                            comparison=comparison))
    controls = []
    for units in (2, 4):
        sizes = sorted(len(b) for _, b, _ in build(out / ('ctl%d' % units), units))
        print('control: lib at %d codegen units' % units, sizes)
        controls.append(dict(control='lib at %d codegen units' % units, body_bytes=sizes))
    result = dict(target_sha256=sha(target.data), records=records, controls=controls)
    for fname, data in (('bodies.bin', body), ('compiled.json', (json.dumps(result, indent=2) + chr(10)).encode())):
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
