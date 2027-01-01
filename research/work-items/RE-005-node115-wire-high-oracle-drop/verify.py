"""Static checks for an oracle configuration entry destructor."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / 'research/work-items/RE-005-node115-wire-high-vote-drop'
spec = importlib.util.spec_from_file_location('wire_vote_drop', BASE/'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def build(path, units):
    args = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--target', v.TARGET,
            '--', '-C', 'link-arg=-Wl,--emit-relocs', f'-Ccodegen-units={units}']
    print(' '.join(args), flush=True)
    env = dict(os.environ, CARGO_HOME=str(path/'home'), CARGO_TARGET_DIR=str(path/'target'),
               CARGO_INCREMENTAL='0')
    proc = subprocess.run(args,cwd=v.workspace(path,HERE),env=env,capture_output=True,text=True)
    if proc.returncode:
        raise SystemExit(proc.stderr)
    return v.Image((path/'target'/v.TARGET/'release'/'wire-high-oracle-drop').read_bytes())


SITES = {0x57a88f0: [(0x57b58f0, 0x57b5d4f), (0x57b58f0, 0x57b5d70)]}


def oracle_fields(body, fields):
    v.require(len(body) == 53, 'entry extent')
    v.require([(r['offset'], r['width'], r['kind'], r['symbol'], r['addend'])
               for r in fields] == [(o, 4, 9, v.SDALLOC, -4) for o in (20, 47)], 'entry fields')
    v.require(body[18:20] == b'\xff\x15' and body[45:47] == b'\xff\x25', 'call and tail')
    v.require(body[4:7] == b'\x48\x8b\x37' and body[24:28] == b'\x48\x8b\x73\x28'
              and body[38:42] == b'\x48\x8b\x7b\x30', 'key and optional decimal')


def context(node):
    reader, value = 0x57b58f0, 0x56cd280
    code = node.body(reader)
    o = 0x57b5b52 - reader
    v.require(code[o] == 0xe8 and v.dest(code, reader, o+1) == value, 'value decoder')
    decoder = node.body(value)
    names = []
    for site, reg, expected in [(0x56cd3ac, 0x15, ['struct UnvalidatedReferenceOracleConfigChange with 5 elements']),
                                (0x56cd500, 0x0d, list('mnrkc'))]:
        off = site - value
        v.require(decoder[off:off+3] == bytes([0x48, 0x8d, reg]), 'reference LEA')
        base = v.dest(decoder, value, off+3)
        for i, name in enumerate(expected):
            slot = base + 16*i
            n = int.from_bytes(node.at(slot+8, 8, '.data.rel.ro'), 'little')
            v.require(n == len(name) and slot in node.got, 'slice extent or relocation')
            addr = node.got[slot]
            v.require(node.at(addr, n, '.rodata') == name.encode(), 'oracle identifier')
            names.append(dict(site=site, slot=slot, address=addr, name=name))
    return dict(caller=reader, decoder=value, identifiers=names)


def controls(src, node, s, t):
    rejected = []
    for image, a, name in [(src, s, 'compiled'), (node, t, 'target')]:
        original = image.at
        for offset in (6, 20, 27, 47):
            def changed(p, n, section):
                raw = original(p, n, section)
                if p == a and n == 53:
                    return raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset+1:]
                return raw
            image.at = changed
            try:
                v.prove(src, node, s, t, False)
            except ValueError:
                rejected.append([name, offset])
            else:
                raise ValueError('accepted changed entry drop')
            finally:
                image.at = original
    return rejected


def replay(path, node):
    src = build(path, 16)
    s = src.function('UnvalidatedReferenceOracleConfigChange')
    fields = src.fields(s)
    oracle_fields(src.body(s), fields)
    alloc = v.callee(src, node, src.function(v.SDALLOC), 0x635de30)
    v.require(alloc['masks'] == [[36,42],[47,22],[58,42],[161,4]], 'allocator fields')
    records = []
    for t, sites in SITES.items():
        oracle_fields(node.body(t), fields)
        row = v.prove(src, node, s, t, False)
        for caller, site in sites:
            code = node.body(caller)
            o = site - caller
            v.require(0 <= o <= len(code)-5 and code[o] == 0xe8 and
                      v.dest(code, caller, o+1) == t, 'entry caller')
        row.update(source_offset=0, callers=sites, rejected=controls(src, node, s, t))
        print(hex(t), row['comparison'], 'rejected', row['rejected'])
        records.append(row)
    summary = v.summarize([r['comparison'] for r in records])
    print(summary)
    return src.body(s), dict(work_item=HERE.name, target_sha256=v.SHA, allocator=alloc,
                             context=context(node), records=records, summary=summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip()
    v.require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    v.require(v.sha(data) == v.SHA, 'node digest')
    print(HERE.name,v.SHA,version)
    node = v.Image(data,True)
    (ROOT/'work').mkdir(exist_ok=True)
    results = []
    for i in (1,2):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
            print('clean build',i)
            results.append(replay(Path(d),node))
    v.require(results[0] == results[1], 'build drift')
    body,doc = results[0]
    for name,payload in [('bodies.bin',body),('records.json',(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(payload)
        v.require(path.read_bytes() == payload,'evidence drift')
        print(name,v.sha(payload))
    print('PASS two independent offline builds')


if __name__ == '__main__':
    main()
