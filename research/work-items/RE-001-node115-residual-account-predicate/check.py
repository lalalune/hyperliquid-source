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
        assert ops[site] == ('call', hex(SCAN))
        if site+5 != test:
            assert ops[site+5] == ('mov', 'rbx, qword ptr [rsp + 8]')
        assert ops[test] == ('test', 'al, al') and ops[test+2] == ('je', hex(skip))
        assert ops[test+4] == ('mov', store)
        records.append(dict(parent=parent, call=site, test=test, skip=skip,
                            store=store, raw=t.read(site, skip-site).hex()))
    return records


def measure(t, image, root):
    objs, predicate, child = scan['build'](root)
    records = []
    for a, unit in [(SCAN, predicate), (NEXT, child)]:
        code, fields = unit[2:]
        raw = t.body(a)
        assert len(raw) == len(code) == (565 if a == SCAN else 552)
        relocs = scan['prior'].rows(fields)
        stats = scan['compare'](code, raw, relocs)
        assert stats['relocation_qualified']
        edges = base.edges(t, a)
        assert sorted(edges) == [f[0] for f in fields]
        placed = bytearray(code)
        refs = []
        for f, dest in zip(fields, EDGES[a], strict=True):
            off, kind, add, name, *_ = f
            ins, actual = edges[off]
            assert actual == dest and add == -4 and code[off:off+4] == bytes(4)
            if a == SCAN:
                assert kind == 4 and ins.mnemonic == 'call' and name.removeprefix('.text.') == child[1]
            elif dest == 0x64df830:
                assert kind == 9 and 'unwrap_failed' in name and t.relative[dest] == 0x1680c10
            else:
                assert kind == 2 and t.relative[dest] == 0x43a956
                location = base.parallel.bind_constant(t, objs, unit, f, dest)['location']
                assert location.endswith('btree/navigate.rs:'+('534:47' if dest == 0x642fbc0 else '161:36'))
            struct.pack_into('<i', placed, off, dest-a-off-4)
            refs.append(dict(site=ins.address, dest=dest, symbol=base.parallel.stable(name)))
        assert placed == raw and placed != raw[:-1] and placed != raw+b'\0'
        for i in range(len(code)):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert bad != placed
        src, dst = base.frame(unit), image.frame(a)
        if a == NEXT:
            assert (src['personality'], dst['personality']) == ('rust_eh_personality', '0x5cad7b0')
        else:
            assert src['personality'] is None and dst['personality'] is None and dst['lsda'] is None
            wrong = bytearray(raw)
            struct.pack_into('<i', wrong, 0x194, 0x513f720-SCAN-0x198)
            assert scan['compare'](code, wrong, relocs)['relocation_qualified'] and placed != wrong
        assert unwind.cause(dict(src, personality=dst['personality']), dst) == 'equal'
        records.append(dict(start=a, end=t.fdes[a]['end'], fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                            source_body_sha256=sha(code), target_body_sha256=sha(raw), comparison=stats,
                            relocations=relocs, bindings=refs, source_frame=src, target_frame=dst))
    records[0]['source_offset'] = 0
    records[1]['compiler_hex'] = child[2].hex()
    return records, predicate[2]


def check():
    t = scan['Target']()
    assert sha(t.data) == scan['SHA']
    ledger = ITEMS/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    line, = [s.split('\t') for s in ledger.read_text(encoding="utf-8").splitlines() if s.startswith(hex(SCAN)+'\t')]
    assert not line[-1] and int(line[1], 16) == SCAN+565
    image = unwind.Image(t.data)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        path = Path(tmp).resolve()
        records, code = measure(t, image, path/'a')
        assert (records, code) == measure(t, image, path/'b')
        _, control, _ = scan['build'](path/'control', True)
        negative = scan['compare'](control[2], t.body(SCAN), scan['prior'].rows(control[3]))
        assert not negative['relocation_qualified'] and len(control[2]) == 565
    print('node #115', scan['SHA'])
    for r in records:
        print(hex(r['start']), r['comparison']['raw_equal_bytes'], 'raw,',
              r['comparison']['non_relocation_bytes'], 'outside fields, placed equal')
    print('reject 1117 mutations, four length changes and redirected tree call, no-inline control',
          negative['equal_non_relocation_bytes'], '/ 561 outside fields')
    return dict(target_sha256=scan['SHA'], records=records, routes=routes(t), control=negative), code


if __name__ == '__main__':
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, body = check()
    path = str(HERE/'comparison.json')
    files = {Path(path): (json.dumps(doc, indent=2, default=bytes.hex)+'\n').encode(), HERE/'body.bin': body}
    if sys.argv[1:]:
        assert HERE.parent == ITEMS
        key = 'node115-residual-account-predicate-2c6f7c0'
        r = doc['records'][0]
        for w in load()['windows']:
            if w['target'] == 'node115' and SCAN < w['end'] and r['end'] > w['start']:
                assert w['id'] == key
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
            assert p.read_bytes() == b
