"""RE-009 #3923. Shared key projection on both ABCI begin-block routes."""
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
START = 0x5b86500
SLOTS = {0x3d: (0x64df480, 0x6355830, '_rjem_malloc'),
         0x107: (0x64df498, 0x141e264, 'alloc7raw_vec12handle_error')}


def routes(t):
    trace = []
    loc = 0x64aa470
    length, line, col = struct.unpack('<QII', t.read(loc + 8, 16))
    path = t.read(t.relative[loc], length).decode()
    require((path, line, col) == ('l1/src/exchange/begin_block.rs', 1396, 54), 'caller location')
    for root, first, wrapper, second, parent, site, step, skip, consume in [
        (0x5a04e40, 0x5a04fe9, 0x5483850, 0x5483a78, 0x54b66b0, 0x54bf338, 0x54bf38b, 0x54bf3a6, 0x560b5f0),
        (0x5a06600, 0x5a067ad, 0x5483f50, 0x5484194, 0x54a9c70, 0x54b2d08, 0x54b2d55, 0x54b2d70, 0x560b7f0),
    ]:
        events = []
        for a, pc, dest in [(root, first, wrapper), (wrapper, second, parent),
                            (parent, site, START), (parent, step-5, consume)]:
            ins, target = base.edges(t, a)[pc-a+1]
            require(ins.mnemonic == 'call' and ins.address == pc and target == dest, 'caller')
            events.append(dict(start=hex(a), end=hex(t.fdes[a]['end']), site=hex(pc),
                               raw=ins.bytes.hex(), destination=hex(dest)))
        code = {i.address:i for i in t.disassemble(parent,t.body(parent))}
        require(code[site-60].mnemonic == 'lea' and base.edges(t,parent)[site-60-parent+3][1] == loc, 'Location')
        require(code[step].mnemonic == 'add' and code[step].operands[1].imm == 8, 'step')
        require(code[skip].mnemonic == 'je' and code[skip].operands[0].imm == step, 'zero')
        print('route', hex(root), hex(wrapper), hex(parent), hex(site), hex(START), 'step', hex(step))
        events.append(dict(location=path, line=line, column=col, setup_and_loop=t.read(site-21,skip+2-site+21).hex()))
        trace.append(events)
    return trace


def replay(t, tmp, deps):
    source = (HERE/'project.rs').read_text()
    native = t.body(START)
    require(len(native) == 267, 'extent')
    trace = routes(t)
    image = unwind.Image(t.data)
    edges = base.edges(t, START)
    require(edges.keys() == SLOTS.keys(), 'operand coverage')

    def run(name):
        _, fs = lists.build(tmp/name, deps, source, 4)
        unit, = [u for s,u in fs.items() if 'SpecFromIterNested' in s and len(u[2]) == 267]
        code, fields = unit[2:]
        require(code == fs['project'][2] and fields == fs['project'][3], 'projection')
        relocs = prior.rows(fields)
        result = compare(code, native, relocs)
        require(result['relocation_qualified'] and [f[0] for f in fields] == list(SLOTS), result)
        placed, links = bytearray(code), []
        for p, kind, add, ref, *_ in fields:
            slot, dest, token = SLOTS[p]
            ins, va = edges[p]
            require(kind == 9 and add == -4 and code[p:p+4] == bytes(4), 'GOTPCREL')
            require(ins.mnemonic == 'call' and va == slot and t.relative[slot] == dest and token in ref, ref)
            links.append(dict(offset=p, symbol=ref, slot=hex(slot), destination=hex(dest),
                              site=hex(ins.address), raw=ins.bytes.hex()))
            struct.pack_into('<i', placed, p, slot-START-p+add)
        require(placed == native, 'placement')
        src, dst = base.frame(unit), image.frame(START)
        require(src['cfa'] == dst['cfa'] + bytes(4) and src['cie'] == dst['cie'], 'CFI')
        require(src['personality'] is dst['personality'] is src['lsda'] is dst['lsda'] is None, 'EH')
        require(unwind.cause(dict(src, cfa=dst['cfa']),dst) == 'equal', 'frame')
        return code, dict(start=START, source_offset=0, end=START+267, fde=t.fdes[START], symbol=unit[1],
                          target_body_sha256=sha(native), source_body_sha256=sha(code),
                          source_frame=src, target_frame=dst, bindings=links, comparison=result,
                          relocations=relocs)

    code, row = run('first')
    require((code,row) == run('second'), 'two builds')
    print(row['symbol'], row['comparison'])
    print('bindings',row['bindings'])
    relocs = row['relocations']
    hits = [a for a,f in t.fdes.items() if f['end']-a == 267 and
            compare(code, t.body(a), relocs)['relocation_qualified']]
    require(hits == [START], hits)
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(267):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(compare(code, changed, relocs)['relocation_qualified'] == (pos in mask), 'mutation')
        if pos in mask:
            p, = [p for p in edges if p <= pos < p+4]
            require(START+p+4+struct.unpack_from('<i',changed,p)[0] != SLOTS[p][0], 'rebind')
    for p, other in [(0x3d,0x107),(0x107,0x3d)]:
        changed = bytearray(native)
        struct.pack_into('<i', changed, p, SLOTS[other][0]-START-p-4)
        require(compare(code, changed, relocs)['relocation_qualified'] and
                t.relative[SLOTS[other][0]] != SLOTS[p][1], 'swap')
    print('single hit',hex(START),'267 mutations, 8 mask survivors, two slot swaps rejected by binding')
    controls = []
    for name, variant in [('second_word',source.replace('row.0','row.1[0]')),
                          ('short_row',source.replace('[u64; 2]', '[u64; 1]'))]:
        require(source != variant, name)
        _, fs = lists.build(tmp/name,deps,variant,4)
        unit = fs['project']
        require(not prior.qualifies(unit[2], native, unit[3]), name)
        controls.append(dict(name=name, size=len(unit[2]), sha256=sha(unit[2])))
        print('rejected',controls[-1])
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=[row],
                      hits=hits, controls=controls, routes=trace)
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
