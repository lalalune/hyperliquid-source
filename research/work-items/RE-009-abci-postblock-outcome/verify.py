"""RE-009. Compare the post-block row and outcome drops, including the case targets."""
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
    'batch', HERE.parent / 'RE-009-node115-abci-batch-fold/record.py')
batch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch)
from dispatch import Target, compare, operands, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROW, OUTCOME, TABLE = 0x5636f80, 0x563a9c0, 0x928714
prior = batch.prior


def build(path, deps, source, cgu=5):
    path.mkdir()
    (path / 'reply.rs').write_text(source)
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run([*batch.base.BASE, '--crate-name=up', '-Crelocation-model=pie',
                    '-Ccodegen-units='+str(cgu), '--crate-type=lib', '--emit=obj',
                    '-L', 'dependency='+str(deps), '--extern', 'tikv_jemallocator='+str(jem),
                    'reply.rs'], cwd=path, check=True)
    units = list(prior.functions([prior.read_object(p) for p in path.glob('*.o')]))
    def find(token):
        u, = [x for x in units if token in x[1]]
        return u
    return (find('drop_in_place$LT$up..Outcome'), find('drop_in_place$LT$up..Executed'),
            find('up..Input$u20$as'))


def frame(unit):
    obj = unwind.Object(unit[0].data)
    sec, off, n = next((s, p, n) for names, s, p, n in obj.functions() if unit[1] in names)
    require(off == 0 and n == len(unit[2]) and obj.section(sec) == unit[2], 'extent')
    return obj, sec, obj.frame(sec, off)


def switch(t, unit):
    obj, sec, _ = frame(unit)
    tab, add = obj.place(obj.relocations(sec)[30])
    require(add == -4 and obj.section_name(tab) == unit[3][0][3], 'table section')
    rels = obj.relocations(tab)
    require(len(obj.section(tab)) == 64 and sorted(rels) == list(range(0,64,4)), '16 entries')
    starts = {i.address for i in t.disassemble(OUTCOME, t.body(OUTCOME))}
    cases = []
    for p in sorted(rels):
        dest, value = obj.place(rels[p])
        va = OUTCOME + value - p
        require(rels[p][0] == 2 and dest == sec and va in starts, 'case target')
        cases.append(dict(tag=p//4, addend=rels[p][2], kind=2, target=hex(va)))
    placed = b''.join(struct.pack('<i', int(c['target'],16)-TABLE) for c in cases)
    require(placed == t.read(TABLE,64), 'case placement')
    return dict(start=TABLE, raw=obj.section(tab).hex(), placed=placed.hex(), cases=cases)


def measure(t, image, units, start):
    reply, row, prefix = units
    if start == OUTCOME:
        unit = reply
        expected = {30: (2, 'lea', '.rodata.'+reply[1], TABLE)}
        for p in [94,172,264,382]:
            expected[p] = (9, 'jmp' if p == 382 else 'mov', '_rjem_sdallocx', 0x64df4a0)
        require(t.relative[0x64df4a0] == 0x635de30, 'allocator')
    else:
        unit = row
        require(row[0] is reply[0] and prefix[0] is row[0], 'local definitions')
        expected = {8: (4, 'call', prefix[1], 0x5632f20),
                    30: (4, 'jmp', '.text.'+reply[1], OUTCOME),
                    48: (4, 'call', '.text.'+reply[1], OUTCOME),
                    56: (4, 'call', '_Unwind_Resume', 0x63f0a50)}
        require(prior.imports(t)[0x63f0a50] == '_Unwind_Resume', 'PLT')
    code, fields = unit[2:]
    native = t.body(start)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(result['relocation_qualified'] and len(code) == (401 if start == OUTCOME else 60), result)
    decoded = operands(t.disassemble(start, native), start, start+len(native))
    require(set(decoded) == set(expected) == {f[0] for f in fields}, 'field set')
    linked, links = bytearray(code), []
    for p, kind, add, symbol, *_ in fields:
        ins, va = decoded[p]
        require(add == -4 and (kind, ins.mnemonic, symbol, va) == expected[p], (p,symbol))
        struct.pack_into('<i', linked, p, va-start-p+add)
        links.append(dict(offset=p, symbol=symbol, target=hex(va), instruction=hex(ins.address)))
    require(linked == native, 'placement')
    source_frame, target_frame = frame(unit)[2], image.frame(start)
    if start == ROW:
        require(source_frame['personality'] == 'rust_eh_personality'
                and target_frame['personality'] == '0x5cad7b0', 'personality')
    else:
        require(source_frame['personality'] is target_frame['personality'] is None, 'plain frame')
    status = unwind.cause(dict(source_frame, personality=target_frame['personality']), target_frame)
    require(status in ('equal','padding') and source_frame['lsda'] == target_frame['lsda'], status)
    mask = {p+i for p in expected for i in range(4)}
    for p in range(len(code)):
        bad = bytearray(native)
        bad[p] ^= 1
        ok = compare(code, bad, relocs)['relocation_qualified']
        require(ok == (p in mask) and linked != bad, 'mutation')
    print(hex(start), 'raw', result['raw_equal_bytes'], '/', len(code),
          'outside fields', result['equal_non_relocation_bytes'], '/', result['non_relocation_bytes'],
          'placed', len(linked), 'unwind', status, 'LSDA equal', len(code), 'mutations rejected')
    return dict(start=start, end=start+len(code), comparison=result, fde=t.fdes[start],
                source_offset=0 if start == OUTCOME else 401, target_body_sha256=sha(native),
                source_body_sha256=sha(code), relocations=relocs, bindings=links,
                source_frame=source_frame, target_frame=target_frame, unwind_status=status)


def path(t):
    edges = []
    for a, size, calls in [
        (0x5a04e40,6072,{0x5a055b0:0x54897e0}),
        (0x5a06600,6326,{0x5a06db6:0x5486720}),
        (0x5486720,12480,{0x5486d62:0x5601e50,0x548726d:0x5601e50}),
        (0x54897e0,12544,{0x5489ea6:0x5605ee0,0x548a3ad:0x5605ee0}),
        (0x5601e50,16518,{0x560529f:0x5601970,0x56056a7:0x5601970,0x5605c00:ROW,0x5605cc6:ROW}),
        (0x5605ee0,16136,{0x5609274:0x5601be0,0x56095cd:0x5601be0,0x5609b2a:ROW,0x5609bd5:ROW}),
        (0x5601970,623,{0x5601baa:OUTCOME,0x5601bcc:0x5632f20}),
        (0x5601be0,623,{0x5601e1a:OUTCOME,0x5601e3c:0x5632f20}),
    ]:
        code = t.body(a)
        require(len(code) == size, 'caller extent')
        ins = {i.address:i for i in t.disassemble(a,code)}
        for pc, va in calls.items():
            i = ins[pc]
            require(i.mnemonic == 'call' and bytes(i.bytes) == b'\xe8'+struct.pack('<i',va-pc-5), pc)
            edges.append(dict(start=a, end=a+size, pc=hex(pc), dest=hex(va), raw=i.bytes.hex()))
        if size == 623:
            writes = [i for i in ins.values() if i.op_str.startswith((
                'xmmword ptr [r15 + 0x', 'qword ptr [r15 + 0x', 'dword ptr [r15 + 0x'))]
            require([i.op_str.split(']')[0].split()[-1] for i in writes] ==
                    ['0xf0','0x100','0x110','0x118','0x128'], 'output stores')
            for i in writes:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    return edges


def replay(t, tmp, deps):
    source = (HERE/'reply.rs').read_text()
    units = build(tmp/'a', deps, source)
    again = build(tmp/'b', deps, source)
    for first, second in zip(units,again,strict=True):
        require(first[1:] == second[1:] and frame(first)[2] == frame(second)[2], 'repeat')
    image = unwind.Image(t.data)
    row = measure(t, image, units, OUTCOME)
    parent = measure(t, image, units, ROW)
    table = switch(t,units[0])
    require(table == switch(t,again[0]), 'repeat table')
    print('16 table destinations', [c['target'] for c in table['cases']])
    code = units[0][2]
    hits = [a for a,f in t.fdes.items() if f['end']-a == 401
            and prior.qualifies(code,t.body(a),units[0][3])]
    require(hits == [OUTCOME], hits)
    print('unique 401-byte FDE match, two builds agree')
    calls = path(t)
    print(len(calls), 'direct call edges checked')
    require(len(units[2][2]) == 6 and len(t.body(0x5632f20)) == 4379, 'external prefix')
    controls = []
    for name, variant, n in [
        ('single',source,1),
        ('stride',source.replace('D(Vec<u64>)','D(Vec<u32>)'),5),
        ('tag',source.replace('    M(Vec<String>),\n    N,','    M,\n    N(Vec<String>),'),5),
    ]:
        require(variant != source or n == 1, 'control source')
        other = build(tmp/name,deps,variant,n)[0]
        match = prior.qualifies(other[2],t.body(OUTCOME),other[3])
        require(match == (name == 'tag'), name)
        if match:
            try:
                switch(t,other)
            except ValueError as err:
                require(str(err) == 'case placement', str(err))
            else:
                raise ValueError('bad cases accepted')
        print(name, len(other[2]), 'shape', match, 'rejected')
        controls.append(dict(name=name, length=len(other[2]), shape=match, sha256=sha(other[2])))
    return code+units[1][2], dict(target_sha256=SHA, records=[row], parent=parent, table=table,
                                 edges=calls, controls=controls, source_sha256=sha(source.encode()))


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
            batch.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
