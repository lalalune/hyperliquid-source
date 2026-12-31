"""RE-004 #3913. Full-FDE comparison of the fee-schedule nonfinite check."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/'work/fees-schedule-scan'
ITEMS = ROOT/'research/work-items'
VA, TREE, PARENT = 0x3d3b6c0, 0x37c7260, 0x36a1c20
LABELS = {VA: 'FeeSchedule nonfinite scan over tier vectors, scalar pair and destinations'}
WINDOW_PREFIX = 'node115-fees-schedule-scan-'


def build_delta(records, bodies_sha, census_sha):
    row, = records
    assert row['start'] == VA and row['end'] == VA+1173 and row['result']['relocation_qualified']
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base+'/bodies.bin', base+'/census.json'
    assert bodies_sha == row['source_body_sha256']
    w = dict(id=WINDOW_PREFIX+format(VA, 'x'), label=LABELS[VA], target='node115', component='fees',
             start=VA, end=row['end'], target_body_sha256=row['target_body_sha256'],
             source_kind='Rust 1.95.0 local ThinLTO', boundary_basis='Complete x86-64 FDE and post-ThinLTO STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=1173, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    a = runpy.run_path(str(ITEMS/'RE-004-fees-user-insertion/census.py'))
    place = runpy.run_path(str(ITEMS/'RE-004-fees-schedule-drop/census.py'))['place']
    target, pretty, refs, span = (a[k] for k in ('target', 'pretty', 'refs', 'span'))
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = pretty.image_tools(blob)
    read, _, dyn, _ = tools
    parent = fs.range_of(PARENT)
    assert (parent['start'], parent['end']) == (PARENT, PARENT+5599)
    assert sorted(target.callers(img, fs, VA)) == [PARENT]
    assert [x for x, d in a['calls'](img, fs, PARENT) if d == VA] == [0x36a2651]
    assert a['calls'](img, fs, VA) == [(VA+0x403, TREE)]
    site = read(0x36a2649, 21)
    assert site == bytes.fromhex('488dbc2440010000e86a90690084c00f8578040000')
    print('caller 0x36a2651', site.hex(), 'tree call', hex(VA+0x403))

    def load(run):
        path, = (WORK/run).glob('model.*.rcgu.o')
        u = pretty.parse(path.read_bytes())
        scan, = [s for s in u[3] if s[1] == 2 and '4scanI' in s[0]]
        tree, = [s for s in u[3] if s[1] == 2 and '4IterAhj14_dE' in s[0] and '4next' in s[0]]
        return u, scan, tree

    def tree_unwind(frame, obj, cie, lsda, view):
        # The compiler ends this FDE with four additional DW_CFA_nop bytes.
        assert len(obj) == 44 and obj[:4] == struct.pack('<I', 40) and obj[-4:] == bytes(4)
        result = a['common']['unwind'](frame, struct.pack('<I', 36)+obj[4:-4], cie, lsda, view)
        result.update(object_fde=obj.hex(), extra_nops=4)
        return result

    def check(run):
        u, scan, tree = load(run)
        rows = []
        for va, s, size, bindings in [
            (VA, scan, 1173, [(1028, 4, TREE)]),
            (TREE, tree, 532, [(505, 2, 0x646ebd8), (511, 9, 0x64df830),
                              (520, 2, 0x646aa60), (526, 9, 0x64df830)]),
        ]:
            frame = fs.range_of(va)
            assert (frame['start'], frame['end']) == (va, va+size)
            assert s[3:] == (0, size)
            code, raw = span(u, s), read(va, size)
            assert len(code) == size
            fields, locations = [], []
            for binding, (o, k, add, t) in zip(bindings, refs(u, s[2]), strict=True):
                dest = binding[2]
                assert (o, k, add) == (*binding[:2], -4) and code[o:o+4] == bytes(4)
                name = (t[0] or u[0][t[2]]['name']).removeprefix('.text.')
                if k == 4:
                    assert code[o-1] == 0xe8 and name == tree[0] and t[2] == tree[2]
                elif k == 9:
                    assert name.endswith('13unwrap_failed') and code[o-2:o] == b'\xff\x15'
                    assert dyn[dest] == (8, 0, 0x1680c10)
                else:
                    ptr, = list(refs(u, t[2]))
                    assert ptr[:3] == (0, 1, 0)
                    loc = span(u, t)
                    assert loc == read(dest, 24)
                    _, n, line, col = struct.unpack('<QQII', loc)
                    assert (line, col) == {505: (534, 47), 520: (161, 36)}[o]
                    assert dyn[dest] == (8, 0, 0x43a956)
                    path = read(0x43a956, n)
                    assert span(u, ptr[3]) == path+b'\0' and path.endswith(b'/btree/navigate.rs')
                    locations.append(dict(address=dest, path=path.decode(), line=line, column=col))
                fields.append(dict(offset=o, kind=k, width=4, addend=add, symbol=name, symbol_va=dest))
            stats = a['byte_progress'].compare(code, raw, fields)
            linked = place(code, fields, va)
            assert stats['relocation_qualified'] and linked == raw
            unwind = a['support']['frame_check'](u, s[2], s[0], frame, tools, tree_unwind)
            for i, f in enumerate(fields):
                moved = fields.copy()
                moved[i] = dict(f, symbol_va=f['symbol_va']+1)
                assert place(code, moved, va) != raw
            for bit in range(size*8):
                changed = bytearray(raw)
                changed[bit//8] ^= 1 << (bit%8)
                assert linked != changed
            assert read(va+1, size) != linked != read(va-1, size)
            rows.append(dict(start=va, end=va+size, symbol=s[0], frame=frame, unwind=unwind,
                             target_hex=raw.hex(), target_body_sha256=pretty.sha(raw), source_offset=0,
                             source_body_sha256=pretty.sha(code), result=stats, relocations=fields,
                             locations=locations))
        rows[1]['source_hex'] = span(u, tree).hex()
        return span(u, scan), rows

    code, (row, helper) = check('a')
    assert (code, [row, helper]) == check('b')
    for r in (row, helper):
        print(hex(r['start']), hex(r['end']), 'FDE', hex(r['frame']['fde']),
              'raw', r['result']['raw_equal_bytes'], 'placed', r['end']-r['start'],
              'fields', len(r['relocations']), 'extra CFI nops', r['unwind']['extra_nops'])
    shapes = [v for v in fs.starts if read(v, 16) == code[:16] and fs.range_of(v)['end'] == v+1173
              and read(v, 1028) == code[:1028] and read(v+1032, 141) == code[1032:]]
    assert shapes == [VA]
    u, s, t = load('control')
    control = span(u, s)
    assert len(control) == len(code)
    ref, = list(refs(u, s[2]))
    assert ref[:3] == (1028, 4, -4) and ref[3][2] == t[2]
    diff = [i for i, (x, y) in enumerate(zip(control, code)) if x != y]
    assert diff == [*range(1010, 1017), 1128]
    assert place(control, row['relocations'], VA) != read(VA, 1173)
    print('single-chain control differs at', diff)
    print('unique scan, no new helper credit, rejected 13640 bit changes, 5 moved bindings, 4 shifted starts')
    doc = dict(target_sha256=target.SHA256, caller=parent, site_hex=site.hex(), records=[row],
               excluded_helper=helper, single_chain_control_hex=control.hex(), control_diff=diff)
    for name, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
