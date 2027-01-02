"""RE-001 #3929. Account predicate in the two alternate check paths."""
from pathlib import Path
import json
import runpy
import struct
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path('research/work-items')
scan = runpy.run_path(str(ITEMS/'RE-009-abci-account-scan/verify.py'))
from vaults_registry_i3925 import load, upsert_windows

sha, base, unwind = scan['sha'], scan['base'], scan['unwind']
SCAN, NEXT = 0x2c6f7c0, 0x2390650
EDGES = {SCAN: [NEXT], NEXT: [0x642fbc0, 0x64df830, 0x642e318, 0x64df830]}


def routes(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records = []
    for parent, site, test, skip, store in [
        (0x2a1dd50, 0x2a1e1f5, 0x2a1e1ff, 0x2a1e20e, 'word ptr [rbx + 0x10], 0x15c'),
        (0x2d3cc30, 0x2d3d03e, 0x2d3d043, 0x2d3d052, 'word ptr [r14], 0x81'),
    ]:
        ops = {a: (m, v) for a, _, m, v in md.disasm_lite(t.body(parent), parent)}
        if not (ops[site] == ('call', hex(SCAN))):
            raise AssertionError()
        if site+5 != test:
            if not (ops[site+5] == ('mov', 'rbx, qword ptr [rsp + 8]')):
                raise AssertionError()
        if not (ops[test] == ('test', 'al, al') and ops[test+2] == ('je', hex(skip))):
            raise AssertionError()
        if not (ops[test+4] == ('mov', store)):
            raise AssertionError()
        records.append(dict(parent=parent, call=site, test=test, skip=skip,
                            store=store, raw=t.read(site, skip-site).hex()))
    return records


def measure(t, image, root):
    objs, predicate, child = scan['build'](root)
    records = []
    for a, unit in [(SCAN, predicate), (NEXT, child)]:
        code, fields = unit[2:]
        raw = t.body(a)
        if not (len(raw) == len(code) == (565 if a == SCAN else 552)):
            raise AssertionError()
        relocs = scan['prior'].rows(fields)
        stats = scan['compare'](code, raw, relocs)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        edges = base.edges(t, a)
        if not (sorted(edges) == [f[0] for f in fields]):
            raise AssertionError()
        placed = bytearray(code)
        refs = []
        for f, dest in zip(fields, EDGES[a], strict=True):
            off, kind, add, name, *_ = f
            ins, actual = edges[off]
            if not (actual == dest and add == -4 and code[off:off+4] == bytes(4)):
                raise AssertionError()
            if a == SCAN:
                if not (kind == 4 and ins.mnemonic == 'call' and name.removeprefix('.text.') == child[1]):
                    raise AssertionError()
            elif dest == 0x64df830:
                if not (kind == 9 and 'unwrap_failed' in name and t.relative[dest] == 0x1680c10):
                    raise AssertionError()
            else:
                if not (kind == 2 and t.relative[dest] == 0x43a956):
                    raise AssertionError()
                location = base.parallel.bind_constant(t, objs, unit, f, dest)['location']
                if not (location.endswith('btree/navigate.rs:'+('534:47' if dest == 0x642fbc0 else '161:36'))):
                    raise AssertionError()
            struct.pack_into('<i', placed, off, dest-a-off-4)
            refs.append(dict(site=ins.address, dest=dest, symbol=base.parallel.stable(name)))
        if not (placed == raw and placed != raw[:-1] and placed != raw+b'\0'):
            raise AssertionError()
        for i in range(len(code)):
            bad = bytearray(raw)
            bad[i] ^= 1
            if not (bad != placed):
                raise AssertionError()
        src, dst = base.frame(unit), image.frame(a)
        if a == NEXT:
            if not ((src['personality'], dst['personality']) == ('rust_eh_personality', '0x5cad7b0')):
                raise AssertionError()
        else:
            if not (src['personality'] is None and dst['personality'] is None and dst['lsda'] is None):
                raise AssertionError()
            wrong = bytearray(raw)
            struct.pack_into('<i', wrong, 0x194, 0x513f720-SCAN-0x198)
            if not (scan['compare'](code, wrong, relocs)['relocation_qualified'] and placed != wrong):
                raise AssertionError()
        if not (unwind.cause(dict(src, personality=dst['personality']), dst) == 'equal'):
            raise AssertionError()
        records.append(dict(start=a, end=t.fdes[a]['end'], fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                            source_body_sha256=sha(code), target_body_sha256=sha(raw), comparison=stats,
                            relocations=relocs, bindings=refs, source_frame=src, target_frame=dst))
    records[0]['source_offset'] = 0
    records[1]['compiler_hex'] = child[2].hex()
    return records, predicate[2]


def check():
    t = scan['Target']()
    if not (sha(t.data) == scan['SHA']):
        raise AssertionError()
    ledger = ITEMS/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    line, = [s.split('\t') for s in ledger.read_text().splitlines() if s.startswith(hex(SCAN)+'\t')]
    if not (not line[-1] and int(line[1], 16) == SCAN+565):
        raise AssertionError()
    image = unwind.Image(t.data)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        path = Path(tmp).resolve()
        records, code = measure(t, image, path/'a')
        if not ((records, code) == measure(t, image, path/'b')):
            raise AssertionError()
        _, control, _ = scan['build'](path/'control', True)
        negative = scan['compare'](control[2], t.body(SCAN), scan['prior'].rows(control[3]))
        if not (not negative['relocation_qualified'] and len(control[2]) == 565):
            raise AssertionError()
    print('node #115', scan['SHA'])
    for r in records:
        print(hex(r['start']), r['comparison']['raw_equal_bytes'], 'raw,',
              r['comparison']['non_relocation_bytes'], 'outside fields, placed equal')
    print('reject 1117 mutations, four length changes and redirected tree call, no-inline control',
          negative['equal_non_relocation_bytes'], '/ 561 outside fields')
    return dict(target_sha256=scan['SHA'], records=records, routes=routes(t), control=negative), code


if __name__ == '__main__':
    if not (__debug__ and sys.argv[1:] in ([], ['--register'])):
        raise AssertionError()
    doc, body = check()
    path = str(HERE/'comparison.json')
    files = {Path(path): (json.dumps(doc, indent=2, default=bytes.hex)+'\n').encode(), HERE/'body.bin': body}
    if sys.argv[1:]:
        if not (HERE.parent == ITEMS):
            raise AssertionError()
        key = 'node115-residual-account-predicate-2c6f7c0'
        r = doc['records'][0]
        for w in load()['windows']:
            if w['target'] == 'node115' and SCAN < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        window = dict(id=key, component='abci', target='node115', start=SCAN, end=r['end'],
                      label='State quote account predicate for checks 0x81 and 0x15c (0x2c6f7c0)',
                      source_kind='Rust 1.95.0 RE-009 account scan model, ThinLTO',
                      boundary_basis='Complete #115 FDE, two branch sites and equal STT_FUNC extent',
                      target_body_sha256=r['target_body_sha256'], evidence=path,
                      source=dict(path=str(HERE/'body.bin'), offset=0, length=len(body), encoding='binary',
                                  body_sha256=sha(body)),
                      relocations=dict(path=path, pointer=['records', 0, 'relocations']))
        for p, b in files.items():
            p.write_bytes(b)
        upsert_windows([window], shard='research/byte-windows/fp-abci.json',
                       evidence={str(p): sha(b) for p, b in files.items()})
    else:
        for p, b in files.items():
            if not (p.read_bytes() == b):
                raise AssertionError()
