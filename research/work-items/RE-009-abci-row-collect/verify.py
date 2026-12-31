"""RE-009 #3923. Inner Rayon list collection for 20-byte keys."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior
GOT = {new: base.GOT[old] for new, old in zip(
    (0xf9, 0x114, 0x125, 0x152, 0x17a), (180, 207, 225, 268, 323), strict=True)}
GOT[0x19c] = (0x64df4a0, 0x635de30, '_rjem_sdallocx')
DATA = {0xf3: 0x64bcb18, 0x102: 0x93ed0f, 0x109: 0x64bcb30,
        0x140: 0x44e728, 0x147: 0x64ab210}


def measure(t, image, objects, functions, unit, path):
    _, caller, a, driver, bridge = path
    direct = {0x97: (driver, '15drive_unindexed'), 0xd5: base.DIRECT[155],
              0x172: (0x5b6d160, 'consumer..CollectResult'),
              0x1a4: (0x63f0a50, '_Unwind_Resume')}
    code, fields = unit[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == 424 and result['relocation_qualified'], result)
    decoded, linked, links = base.edges(t, a), bytearray(code), []
    require(set(decoded) == set(direct) | set(GOT) | set(DATA) == {f[0] for f in fields}, 'operands')
    for field in fields:
        pos, kind, add, ref, *_ = field
        inst, va = decoded[pos]
        require(add == -4, 'addend')
        row = dict(offset=pos, instruction=hex(inst.address), target=hex(va),
                   symbol=base.parallel.stable(ref))
        if pos in direct:
            dest, token = direct[pos]
            require(kind == 4 and inst.mnemonic == 'call' and dest == va and token in ref, row)
            if pos == 0x1a4:
                require(prior.imports(t)[va] == ref, 'PLT')
            else:
                child = functions[ref]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                if pos == 0x97:
                    require(len(child[2]) == 5 and child[2][0] == 0xe9, 'driver edge')
                    ref2 = child[3][0][3]
                    row['tail'] = base.parallel.stable(ref2)
                    inner = functions[ref2.removeprefix('.text.')]
                    row['tail_length'] = len(inner[2])
                    row['tail_qualifies'] = prior.qualifies(inner[2], t.body(va), inner[3])
                    print('driver tail', hex(va), row['tail_length'], row['tail_qualifies'])
        elif pos in GOT:
            slot, dest, token = GOT[pos]
            require(kind == 9 and slot == va and t.relative[slot] == dest and token in ref, row)
            row['destination'] = hex(dest)
        else:
            require(kind == 2 and va == DATA[pos] and inst.mnemonic == 'lea', row)
            row.update(base.parallel.bind_constant(t, objects, unit, field, va))
            if 'location' in row:
                row['location'] = base.parallel.crate_path(row['location'])
        links.append(row)
        struct.pack_into('<i', linked, pos, va-a-pos+add)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require(src['personality'] == 'rust_eh_personality' and dst['personality'] == '0x5cad7b0', 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    for _,_,_,other,_ in lists.PATHS:
        if other != driver:
            corrupt = bytearray(native)
            struct.pack_into('<i', corrupt, 0x97, other-a-0x9b)
            require(compare(code, corrupt, relocs)['relocation_qualified'] and linked != corrupt, 'swap')
    return dict(start=a, end=a+424, fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                caller=hex(caller), bridge=hex(bridge), source_offset=0,
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst, unwind=status)


def replay(t, tmp, deps):
    source = (HERE/'inner.rs').read_text()
    image = unwind.Image(t.data)
    routes = lists.routes(t)

    def run(name):
        objects, fs = lists.build(tmp/name, deps, source, 4)
        unit, = [u for s,u in fs.items() if 'collect_with_consumer' in s]
        rows = [measure(t, image, objects, fs, unit, p) for p in lists.PATHS]
        return unit[2], rows

    code, rows = run('first')
    require((code, rows) == run('repeat'), 'repeat')
    hits = [a for a,f in t.fdes.items() if f['end']-a == 424 and
            compare(code, t.body(a), rows[0]['relocations'])['relocation_qualified']]
    require(sorted(hits) == sorted(r['start'] for r in rows), hits)
    for row in rows:
        r = row['comparison']
        print(hex(row['start']), 'raw', r['raw_equal_bytes'], '/ 424, outside',
              r['equal_non_relocation_bytes'], 'fields', len(row['bindings']),
              'unwind equal; 424 mutations and two swaps rejected')
    controls = []
    for name, variant in [
        ('ordinary', (lists.HERE/'rows.rs').read_text()),
        ('wide', source.replace('[u8; 20]', '[u8; 24]')),
    ]:
        require(variant != source, name)
        _, fs = lists.build(tmp/name, deps, variant, 4)
        candidates = [u for s,u in fs.items() if 'collect_with_consumer' in s]
        require(candidates and not any(prior.qualifies(u[2], t.body(hits[0]), u[3])
                                       for u in candidates), name)
        sizes = sorted(len(u[2]) for u in candidates)
        print('rejected', name, sizes)
        controls.append(dict(name=name,lengths=sizes))
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=rows,
                      hits=hits, controls=controls, routes=routes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
