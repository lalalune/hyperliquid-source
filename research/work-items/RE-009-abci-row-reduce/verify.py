"""RE-009 #3923. Adjacent partitions in the 136-byte row reducer."""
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
A = 0x5adf9c0
FIELDS = {
    0x59: (9, 0x64df4a0, '_rjem_sdallocx'),
    0x127: (2, 0x64bc600, ''),
    0x12d: (9, 0x64df520, 'panic_const_add_overflow'),
    0x136: (2, 0x64bc618, ''),
    0x13c: (9, 0x64df520, 'panic_const_add_overflow'),
    0x153: (4, 0x5b0da90, 'CollectResult'),
    0x15e: (4, 0x5b0da90, 'CollectResult'),
    0x166: (4, 0x63f0a50, '_Unwind_Resume'),
}


def measure(t, image, objects, functions):
    unit, = [u for s,u in functions.items() if 'CollectReducer' in s and '6reduce' in s]
    code, fields = unit[2:]
    native = t.body(A)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == 362 and result['relocation_qualified'], result)
    decoded, linked, links = base.edges(t, A), bytearray(code), []
    require(set(decoded) == set(FIELDS) == {f[0] for f in fields}, 'operands')
    for field in fields:
        pos, kind, add, ref, *_ = field
        inst, va = decoded[pos]
        reloc, dest, token = FIELDS[pos]
        require(add == -4 and token in ref and kind == reloc and dest == va, ref)
        row = dict(offset=pos, instruction=hex(inst.address), target=hex(va),
                   symbol=base.parallel.stable(ref))
        if kind == 4:
            require(inst.mnemonic == 'call', row)
            if va == 0x63f0a50:
                require(prior.imports(t)[va] == ref, 'PLT')
            else:
                child = functions[ref.removeprefix('.text.')]
                require(prior.qualifies(child[2], t.body(va), child[3]), 'slice cleanup')
                row.update(child_length=len(child[2]), child_sha256=sha(child[2]))
        elif kind == 9:
            slot_target = 0x635de30 if pos == 0x59 else 0x1681da0
            require(t.relative[va] == slot_target, 'GOT')
            row['destination'] = hex(slot_target)
        else:
            row.update(base.parallel.bind_constant(t, objects, unit, field, va))
            row['location'] = base.parallel.crate_path(row['location'])
        links.append(row)
        struct.pack_into('<i', linked, pos, va-A-pos+add)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(A)
    require(src['personality'] == 'rust_eh_personality' and dst['personality'] == '0x5cad7b0', 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    for pos, wrong in ((0x127, 0x64bc618), (0x153, 0x5b6d160)):
        corrupt = bytearray(native)
        struct.pack_into('<i', corrupt, pos, wrong-A-pos-4)
        require(compare(code, corrupt, relocs)['relocation_qualified'] and linked != corrupt, 'swap')
    return code, dict(start=A, end=A+362, fde=t.fdes[A], symbol=base.parallel.stable(unit[1]),
                source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(native),
                comparison=result, relocations=relocs, bindings=links,
                source_frame=src, target_frame=dst, unwind=status)


def replay(t, tmp, deps):
    source = (HERE/'reduce.rs').read_text()
    image = unwind.Image(t.data)
    routes = lists.routes(t)
    for path in routes[:3]:
        print('bridge call', next(x['call'] for x in path if x['dest'] == hex(A)))
    code, row = measure(t, image, *lists.build(tmp/'first', deps, source, 1))
    require((code,row) == measure(t, image, *lists.build(tmp/'repeat', deps, source, 1)), 'repeat')
    hits = [a for a,f in t.fdes.items() if f['end']-a == 362 and
            compare(code, t.body(a), row['relocations'])['relocation_qualified']]
    require(hits == [A], hits)
    r = row['comparison']
    print(hex(A), 'raw', r['raw_equal_bytes'], '/ 362, outside', r['equal_non_relocation_bytes'],
          'fields', len(row['bindings']), 'unwind equal; 362 mutations and two swaps rejected')
    controls = []
    for name, variant, n in [
        ('single', (lists.HERE/'rows.rs').read_text(), 4),
        ('wider', source.replace('Data(Vec<Detail>, [u64; 11])', 'Data(Vec<Detail>, [u64; 12])')
                        .replace('== 136', '== 144'), 1),
    ]:
        require(variant != source, name)
        _, fs = lists.build(tmp/name, deps, variant, n)
        candidates = [u for s,u in fs.items() if 'CollectReducer' in s and '6reduce' in s]
        require(candidates and not any(prior.qualifies(u[2], t.body(A), u[3]) for u in candidates), name)
        sizes = sorted(len(u[2]) for u in candidates)
        print('rejected', name, sizes)
        controls.append(dict(name=name,lengths=sizes))
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=[row],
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
