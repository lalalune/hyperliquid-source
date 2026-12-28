"""Rebuild the four-field visitor without modifying the reference fixture."""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-l1-history-asset'))
from visitors import (CONTROL, ROOT, tr, own, uw, symbols, record, refs, section,
                      resolve, data, read, check, dest, compare, bind, helper, formatter)


def compile_reader(work):
    h = work / 'harness'
    shutil.copytree(HERE.parent / 'RE-001-node115-foundation-seqmap-json-visitors/harness', h)
    manifest = h / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../../../src/', '../../../src/')
                        .replace('../../RE-', '../../../research/work-items/RE-'), encoding="utf-8")
    src = h / 'l/src/trackers.rs'
    src.write_text(src.read_text(encoding="utf-8").replace('VaultOwnership', 'Ownership')
                   .replace('VaultUserState', 'UserState'), encoding="utf-8")
    triple = 'x86_64-unknown-linux-gnu'
    name = 'seqmap_json_visitors'
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '-p', name, '--bin', name,
                    '--manifest-path', manifest, '--offline', '--locked', '--release',
                    '--target', triple, '--target-dir', work / 'build', '--', '-Clinker=true'],
                   check=True, cwd=ROOT, env=dict(os.environ, CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
                   RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'))
    return work / 'build' / triple / 'release/deps'


def ownership(o, y, defs):
    u, z = resolve(o, y, defs)
    (r, method), = refs(u, section(u, z))
    table = 0x649abd8
    check(data(u, z) == read(table, 32) and r['r_offset'] == 24 and
          r['r_info_type'] == 1 and not r['r_addend'] and '9Ownership' in method.name
          and '8Expected3fmt' in method.name, 'ownership method')
    fn = tr.im.relative[table + 24]
    check(fn == 0x4d9c3d0, 'Ownership::expecting')
    return formatter(*helper(u, method, defs), fn, defs, 'struct Ownership')


def collect(folder):
    tr.im = own.Image(own.TARGET.read_bytes())
    check(tr.sha(tr.im.data) == own.SHA, 'node')
    tr.ends = dict(own.load_fdes(tr.im.data))
    tr.LITERAL = b'struct UserState with 4 elements'
    (o, _, path), _, defs = tr.find(folder)
    s, = [sym for sym in symbols(o).iter_symbols() if sym['st_size'] and
          all(k in sym.name for k in ('9UserStateNt', '11Deserialize11deserializeNt',
                                      '9visit_seq', '15SeqDeserializer', '6Copied'))]
    row = record(CONTROL, o, s)
    obj = uw.Object(path.read_bytes()).frame(s['st_shndx'], 0)
    target = uw.load_target().frame(CONTROL)
    check(not uw.differences(obj, target) and obj['sites'] == target['sites'], 'unwind')
    row['unwind'] = {k: v.hex() if isinstance(v, bytes) else v for k, v in target.items()}
    body = bytes.fromhex(row['source_hex'])
    linked = bytes.fromhex(row['target_hex'])
    fields = row['relocations']
    bindings, helpers, sites = {}, {}, {}
    for x, (_, y) in zip(fields, refs(o, section(o, s)), strict=True):
        i, k = x['offset'], x['symbol']
        v = dest(linked, CONTROL, i)
        check(x['width'] == 4 and x['addend'] == -4 and body[i:i+4] == bytes(4)
              and bindings.setdefault(k, v) == v, k)
        if v == 0x64979b8:
            u, z = resolve(o, y, defs)
            (r, literal), = refs(u, section(u, z))
            start = r['r_addend']
            text = data(*resolve(u, literal, defs))[start:start+32]
            ptr = tr.im.relative[v]
            check(x['type'] == 2 and r['r_info_type'] == 1 and not r['r_offset']
                  and data(u, z) == read(v, 16) == bytes(8) + (32).to_bytes(8, 'little')
                  and text == read(ptr, 32) == tr.LITERAL, 'description')
            proof = dict(pool_offset=start, literal=hex(ptr), context=text.decode())
        elif i == 107:
            check(v == 0x649abd8 and x['type'] == 2, 'ownership table')
            proof = ownership(o, y, defs)
        else:
            proof = bind(o, y, v, x['type'], k, defs, helpers)
        sites[str(i)] = dict(address=hex(v), proof=proof)
    row.update(sites=sites, source_offset=0)
    return dict(sha256=own.SHA, records=[row], helpers=helpers)


def serialize(doc):
    # LLVM's local symbol suffix can depend on the temporary build directory.
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    text = re.sub(r'\.llvm\.[0-9]+', '', text)
    text = re.sub(r'\.Lanon\.[a-f0-9]{32}\.', '.Lanon.', text)
    return (text + '\n').encode()


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--emit']), 'expected optional --emit')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        doc = collect(compile_reader(Path(tmp)))
    body = bytes.fromhex(doc['records'][0]['source_hex'])
    for name, buf in [('records.json', serialize(doc)), ('bodies.bin', body)]:
        if sys.argv[1:]:
            (HERE / name).write_bytes(buf)
        else:
            check(buf == (HERE / name).read_bytes(), name)
    print('compiler replay matched UserState and Ownership')
