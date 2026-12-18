"""RE-012 #3927 Linux x86-64 #115 startup height scan and directory exits."""
import argparse
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

from helpers import helpers, compare
from frames import objects, unwind, compare_rules
from walk import require, displacement, paths

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, WORK / path / 'verify.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load('height', 'RE-012-node115-startup-end-height-rebuild')
arg = load('cache', 'RE-012-node115-startup-count-1500e50/argument-cache')
decode = arg.count.decode
# Observed slot VAs (or direct VAs), in object RELA order. Cross-check
# named roles separately with the probe packet's expected symbol map.
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
NEXT, DROP = 0x51ded00, 0x524ebc0
TARGETS = {
    'scan': [0x64e0918, 0x58621b0, 0x64b6828, 0x5616320, 0x448b77, 0x64df6e8,
             0x64b6838, 0x64e0968, 0x5accff0, 0x5b3e6e0, 0x439f32, 0x5966e00,
             FREE, FREE, 0x64b66f8, 0x64b6720, 0x64df9f0, 0x5958cb0, PANIC,
             FREE, FREE, RESUME, PANIC],
    'directory': [0x64b6850, 0x64e0968, 0x64e09d0, 0x5152d00, 0x459e84, FREE,
                  0x5616320, 0x44ea70, 0x582a220, 0x43b857, 0x64df6e8, 0x4ece230,
                  NEXT, FREE, NEXT, NEXT, FREE, NEXT, NEXT, FREE, NEXT,
                  0x4f0df50, 0x439085, 0x582a220, 0x43b857, 0x64df6e8, 0x4ece230,
                  0x64e0938, 0x64dfca8, 0x4ece7b0, FREE, 0x64b6868, 0x64e0958,
                  FREE, DROP, 0x5251590, FREE, DROP, RESUME, PANIC],
}
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64e0918: 0x64f06c0, 0x64df6e8: 0x141e3a0,
         0x64e0968: 0x1501290, 0x64df9f0: 0x5c87d50, 0x64e09d0: 0x15021d0,
         0x64e0938: 0x5cab560, 0x64dfca8: 0x16815e0, 0x64e0958: 0x1500e50}


def data_check(m, address, field):
    raw = bytes.fromhex(field['data'])
    pointers = field['pointers']
    if not pointers:
        require(raw == m.read(address, len(raw)), 'literal')
        return
    if address == 0x64b0ec0:
        require(set(pointers) == {'24', '32', '40'} and len(raw) == 48
                and raw[:24] == m.read(address, 24) and raw[24:] == bytes(24), 'Write table')
        slots = [m.relative[address + at] for at in (24, 32, 40)]
        require(slots == [0x14cd3b0, 0x57d66c0, 0x57d6880], 'Write slots')
        return slots
    if address == 0x64b66f8:
        require(set(pointers) == {'24', '32'} and len(raw) == 40
                and raw[:24] == m.read(address, 24) and raw[24:] == bytes(16), 'Once table')
        slots = [m.relative[address + at] for at in (24, 32)]
        require(slots == [0x5944f60, 0x5940470], 'Once slots')
        return slots
    require(set(pointers) == {'0'} and len(raw) in (16, 24), 'fat pointer')
    zero, size = struct.unpack_from('<QQ', raw)
    text = bytes.fromhex(pointers['0']['text'])[:size]
    require(zero == 0 and len(text) == size and m.read(m.relative[address], size) == text
            and raw[8:16] == m.read(address + 8, 8), 'text or path')
    if len(raw) == 24:
        src = struct.unpack_from('<II', raw, 16)
        dest = struct.unpack('<II', m.read(address + 16, 8))
        require(dest == v.LOCATIONS.get(address, src), 'Location')
        return dict(path=text.decode(), target=dest, source=src)
    return text.decode()


def fields(m, key, row, native, b, pairs):
    start = v.FUNCTIONS[key][0]
    found = []
    for x, y in pairs:
        at = displacement(b[y])
        if at is not None:
            found.append((y + at, x + at))
    relas = row['relocations']
    require(len(found) == len(relas) == len(TARGETS[key]), 'RELA count')
    links = []
    for (y, x), r, expected in zip(sorted(found), relas, TARGETS[key]):
        require((y, 4, -4) == (r['offset'], r['width'], r['addend']), 'RELA geometry')
        dest = start + x + 4 + struct.unpack_from('<i', native, x)[0]
        require(dest == expected, 'RIP or call destination')
        item = dict(target_offset=x, object_offset=y, destination=dest)
        if dest in SLOTS:
            require(r['kind'] == 9 and m.relative[dest] == SLOTS[dest], 'GOT link')
            item['relative'] = SLOTS[dest]
        else:
            require(r['kind'] in (2, 4), 'direct')
        if r['symbol'] == 'data':
            item['data'] = data_check(m, dest, r)
        links.append(item)
    return links


def reject(check):
    try:
        check()
    except ValueError:
        return
    raise ValueError('control unexpectedly accepted')


def controls(key, a, b, left, right, m, row, native, pairs, links):
    inversions = []
    for ins in (a, b):
        total = 0
        for pc, inst in list(ins.items()):
            if inst.group(cs.CS_GRP_JUMP) and inst.mnemonic != 'jmp':
                raw = bytearray(inst.bytes)
                raw[inst.imm_offset - 1] ^= 1
                md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
                md.detail = True
                changed, = md.disasm(bytes(raw), pc)
                require(changed.mnemonic != inst.mnemonic and changed.size == inst.size, 'inversion')
                ins[pc] = changed
                reject(lambda: paths(key, a, b, left, right))
                ins[pc] = inst
                total += 1
        inversions.append(total)
    for link in links:
        bad = bytearray(native)
        bad[link['target_offset']] ^= 1
        reject(lambda: fields(m, key, row, bad, b, pairs))
    pc = 0xa6 if key == 'scan' else 0x185
    bad = {**left, pc: dict(left[pc], landing=0)}
    require(left[pc]['landing'], 'landing control')
    reject(lambda: paths(key, a, b, bad, right))
    return dict(branch_inversions=inversions, target_field_changes=len(links), removed_landings=1)


def sites(code, table, ins):
    return {r['pc']: r for r in arg.sites(code, table, dict.fromkeys(ins))}


def evaluate(folder, m, records, elf, labels, eh, test):
    rows = v.extract(folder)
    seen = set()
    for key, model, ot, obj in objects(folder, v.FUNCTIONS):
        row = rows[key]
        require(row['body'] == model.hex() and key not in seen, 'object selection')
        seen.add(key)
        start, end, _ = v.FUNCTIONS[key]
        fr, = [f for f in records if f['start'] < end and start < f['end']]
        require((fr['start'], fr['end']) == (start, end), 'target overlap')
        native = m.read(start, end - start)
        target = unwind(eh, fr['fde'] - eh['sh_addr'], len(native), start)
        nt = m.read(fr['lsda'], 3 + m.read(fr['lsda'], 3)[2])
        a, b = decode(native), decode(model)
        left, right = sites(native, nt, a), sites(model, ot, b)
        pairs, pads, delta = paths(key, a, b, left, right)
        compare_rules(target, obj, pairs)
        links = fields(m, key, row, native, b, pairs)
        ta, tb = [{pc: idx for idx, pc in enumerate(seq)} for seq in (a, b)]
        count = v.operands(elf, labels, key, native, v.decode(native, start), row, v.decode(model, 0),
                           [(tb[y], ta[x]) for x, y in pairs])
        require(count == len(links), 'role count')
        row.update(start=start, end=end, frame=fr, native=native.hex(), fields=links,
                   native_sha256=sha256(native).hexdigest(), object_sha256=sha256(model).hexdigest(),
                   target_cfi=target, object_cfi=obj, pairs=pairs, landing_pairs=pads, delta=delta,
                   native_lsda=nt.hex(), object_lsda=ot.hex(), native_sites=left, object_sites=right)
        if test:
            checks = controls(key, a, b, left, right, m, row, native, pairs, links)
            changed = dict(obj, rules=[(0, (7, 16, [])), *obj['rules'][1:]])
            reject(lambda: compare_rules(target, changed, pairs))
            checks['changed_entry_rule'] = 1
            print(key, 'bytes target/object', len(native), len(model), 'pairs', len(pairs),
                  'calls', len(left), 'pads', len(pads), 'delta', delta, 'controls', checks)
    require(seen == set(v.FUNCTIONS), 'missing object')
    linked = helpers(folder, v, m, rows, data_check)
    if test:
        for address, helper in linked.items():
            sample = bytearray.fromhex(helper['body'])
            for at in range(len(sample)):
                sample[at] ^= 1
                reject(lambda: compare(m, int(address, 16), dict(helper, body=sample.hex()), data_check))
                sample[at] ^= 1
        print('one mutation per helper byte rejected')
        print(len(linked), 'registered helpers, placed bytes',
              sum(len(row['body']) // 2 for row in linked.values()),
              'outside RELA', sum(row['unmasked'] for row in linked.values()))
    return rows, linked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 2, 'distinct builds')
    m = arg.count.rep.readers.Image()
    digest = sha256(m.data).hexdigest()
    require(digest == v.LINK.BASE.TARGET_SHA, 'target digest')
    print('RE-012 #3927 node #115', digest)
    require(m.read(0x2b41d3c, 6).hex() == 'ff15de599a03' and m.relative[0x64e7720] == 0x595b1a0
            and m.read(0x543db64, 5).hex() == 'e8b7d95100', 'caller edges')
    require(m.read(RESUME, 6).hex() == 'ff2522d70f00', 'resume PLT')
    _, frames = arg.count.output.pool.counter.eh_frame_records(m.data)
    eh = ELFFile(BytesIO(m.data)).get_section_by_name('.eh_frame')
    elf = v.LINK.Elf(m.data)
    v.facts(elf)
    labels = {w['start']: w['label'] for w in v.LINK.BASE.load_registry(v.ROOT)['windows']}
    first, second = [evaluate(folder, m, frames, elf, labels, eh, i == 0)
                     for i, folder in enumerate(args.builds)]
    require(first == second, 'repeat drift')
    raw = (json.dumps(dict(target_sha256=digest, records=first[0], helpers=first[1]), indent=1) + '\n').encode()
    out = HERE / 'comparison.json'
    if args.write:
        out.write_bytes(raw)
    require(out.read_bytes() == raw, 'comparison drift')
    print('two matching exports', sha256(raw).hexdigest())


if __name__ == '__main__':
    main()
