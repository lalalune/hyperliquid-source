"""Static comparison of the node 115 serde VecVisitor<(u64, HashHardQuorum<H>)>::visit_seq pair over rmp_serde
SeqAccess (0x58ca280, 0x58cd140) with the RE-008 vote-tracker type model. Partial: the bodies are not byte-identical."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-maintenance-identity'))
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from dispatch import ROOT, LocalData, Target, compare, require, sha

HARNESS = HERE / 'harness'
TARGETS = {0x58CA280: 826, 0x58CD140: 826}


def build(harness, out):
    shutil.rmtree(out, ignore_errors=True)
    env = {**os.environ, 'RUSTFLAGS': '-C symbol-mangling-version=v0', 'CARGO_INCREMENTAL': '0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--quiet', '--release', '--offline', '--locked',
                    '-p', 'alt_state_decode_bin', '--manifest-path', harness / 'Cargo.toml', '--target-dir', out,
                    '--target', 'x86_64-unknown-linux-gnu', '--', '-Csave-temps'], cwd=ROOT, env=env, check=True)
    found = []
    deps = out / 'x86_64-unknown-linux-gnu/release/deps'
    for file in sorted(deps.glob('alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o')):
        obj = LocalData(file.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            name = name_at(off)
            if info & 15 != 2 or not size or 'HashHardQuorum' not in name or '9visit_seq' not in name \
                    or 'SeqAccess' not in name or 'ReadRefReader' not in name or 'VecVisitorTy' not in name:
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
    found = build(HARNESS, out / 'main')
    require(len(found) == 2, str([(n[-40:], len(b)) for n, b, _ in found]))
    found.sort(key=lambda f: 'AbciDigest' in f[0])
    records, blob = [], b''
    for start, (name, body, relocs) in zip(sorted(TARGETS), found):
        native = target.body(start)
        fields = [r for r, _ in relocs]
        comparison = compare(body, native, fields)
        print(hex(start), len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        records.append(dict(start=start, end=start + len(native), symbol=name, target_body_sha256=sha(native),
                            source_offset=len(blob), source_length=len(body), source_body_sha256=sha(body),
                            relocations=fields, relocation_symbols=[ref for _, ref in relocs], comparison=comparison))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records)
    for fname, data in (('bodies.bin', blob), ('compiled.json', (json.dumps(result, indent=2, sort_keys=True) + chr(10)).encode())):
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
