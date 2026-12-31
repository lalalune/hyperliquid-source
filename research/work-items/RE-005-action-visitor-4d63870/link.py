"""RE-005 #3912. Predict Action::visit_bytes operands from its compiler records and a paired visitor."""
import argparse
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-007-alt-serde-visitor-links'))
import rebuild as R
import extract as E
from fde_extents import eh_frame_records, sections, uleb

START, END = 0x4d63870, 0x4d67522
CALLER, PAIR = 0x48cccb0, 0x4d67530
require = R.require


def unwind(data, start, size):
    secs = sections(data)
    cies, fdes = eh_frame_records(data, secs)
    frame, = [f for f in fdes if f['start'] == start]
    require(frame['end'] == start + size,
            'FDE boundary or augmentation')
    def at(section, va):
        s, = [s for s in secs if s['name'] == section]
        require(s['address'] <= va < s['address'] + s['size'], 'section')
        return va - s['address'] + s['offset']
    def record(va):
        i = at('.eh_frame', va)
        return data[i:i+4+struct.unpack_from('<I', data, i)[0]]
    cie, fde = record(frame['cie']), record(frame['fde'])
    if frame['lsda'] is None:
        require(cies[frame['cie']]['augmentation'] == 'zR' and fde[16] == 0, 'unexpected CIE')
        return dict(cie=cie.hex(), cfi_bytes=len(fde)-17, cfi_sha256=R.digest(fde[17:]), lsda=None)
    require(cies[frame['cie']]['augmentation'] == 'zPLR' and cie[18] == 0x9b and fde[16] == 4, 'unexpected pointer encoding')
    ls = at('.gcc_except_table', frame['lsda'])
    require(data[ls:ls+3] == b'\xff\xff\x01', 'LSDA format')
    size, i = uleb(data, ls+3, len(data))
    return dict(cie_except_personality=(cie[:19] + cie[23:]).hex(),
                cfi_bytes=len(fde)-21, cfi_sha256=R.digest(fde[21:]), lsda=data[ls:i+size].hex())


def compiled(directory, option, size):
    crate = 'hl_node115_serde_census' if size == END-START else 'hl_node115_serde_w4_census'
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    path, name, body, rows = next_unique(
        (str(p), n, b, rows) for p in sorted(deps.glob(crate + '-*.o'))
        for n, (_, _, b, rows) in E.functions(str(p)).items()
        if E.stem(n) == option['symbol'] and len(b) == size)
    helpers = {}
    fields = [dict(offset=o, kind=k, addend=a, **E.describe(path, name, s, a, helpers))
              for o, k, s, a in rows]
    require(fields == option['fields'], 'compiled operands')
    binary = deps.parent / crate
    row = next_unique(line.split() for line in subprocess.check_output(['nm', '-S', binary], text=True).splitlines()
                      if line.endswith(' ' + name))
    require(int(row[1], 16) == len(body), 'linked symbol size')
    return body, helpers, unwind(binary.read_bytes(), int(row[0], 16), size)


def next_unique(items):
    value, = items
    return value


def paired_error(image, tables, helpers, count):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ends = dict(image.fdes)
    def instructions(a):
        result = list(md.disasm(image.body(a, ends[a]), a))
        require(result[-1].address + result[-1].size == ends[a], 'incomplete witness')
        return result
    calls = [[i.address, int(i.op_str, 16)] for i in instructions(CALLER)
             if i.mnemonic == 'call' and i.op_str in (hex(START), hex(PAIR))]
    require([d for _, d in calls] == [START, START, PAIR], 'unpaired visitor')
    ins = instructions(PAIR)
    hits = []
    for j, lea in enumerate(ins):
        if lea.mnemonic != 'lea' or not lea.op_str.startswith('rcx, [rip'):
            continue
        dest = lea.address + lea.size + struct.unpack_from('<i', lea.bytes, lea.size-4)[0]
        if dest not in tables:
            continue
        setup = ins[j+1:j+4]
        call = ins[j+4]
        if any(i.mnemonic == 'mov' and i.op_str == f'r8d, {count:#x}' for i in setup) and \
                call.mnemonic == 'call' and call.op_str in {hex(h) for h in helpers}:
            hits.append(dict(caller_sites=calls, lea=lea.address, table=dest,
                             call=call.address, helper=int(call.op_str, 16)))
    return next_unique(hits)


SCOPES = {START: END, 0x4d63350: 0x4d6340b, 0x4d63410: 0x4d63450}


def predict(image, symbols, windows, inputs):
    linker = R.Linker(image, symbols, windows)
    fields = inputs[START]['option']['fields']
    table = next_unique(f for f in fields if 'table' in f)
    helper = next_unique(f for f in fields if f.get('code', '').endswith('unknown_variant'))
    choices = linker.candidates(table, START)
    require(len(choices) == 3 and len(table['table']) == 92, 'unexpected variant set')
    proof = paired_error(image, choices, linker.candidates(helper, START), len(table['table']))
    predictions = {}
    for start, item in inputs.items():
        linked, sites = bytearray(item['body']), []
        for f in item['option']['fields']:
            off = f['offset']
            require((f['addend'] == -4 or 'jump' in f) and linked[off:off+4] == bytes(4), 'relocation')
            candidates = linker.candidates(f, start)
            if 'table' in f:
                # The smaller enums use the closest table to the independently placed Action table.
                distances = [abs(x - proof['table']) for x in candidates]
                dest = next_unique(x for x, d in zip(candidates, distances) if d == min(distances))
            elif f.get('code', '').endswith('unknown_variant'):
                require(f['body'] == helper['body'] and proof['helper'] in candidates, 'helper mismatch')
                dest = proof['helper']
            else:
                dest = next_unique(candidates)
            struct.pack_into('<i', linked, off, dest - start - off - 4)
            sites.append(dict(offset=off, kind=f['kind'], addend=f['addend'], destination=dest,
                              candidates=candidates))
        predictions[start] = bytes(linked), sites
    return proof, predictions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', type=Path, nargs=4, metavar=('ACTION1', 'ACTION2', 'DU1', 'DU2'))
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    symbols, windows = R.inputs()
    image = R.WITNESS.Image()
    require((PAIR, 0x4d6861e) in image.extents and (CALLER, 0x48cd399) in image.extents, 'witness FDE')
    inputs = {}
    for start, end in SCOPES.items():
        base = next_unique(w for w in windows if w['start'] == start)
        require(base['end'] == end and (start, end) in image.extents, 'extent')
        row = next_unique(w for w in symbols['windows'] if w['id'] == base['id'])
        option = next_unique(o for o in row['options'] if any(
            f.get('code', '').endswith('unknown_variant') for f in o['fields']))
        source = base['source']
        body = (ROOT / source['path']).read_bytes()[source['offset']:][:end-start]
        require(R.digest(body) == row['body_sha256'] == source['body_sha256'], 'compiler archive')
        if args.builds:
            a, b = args.builds[:2] if start == START else args.builds[2:]
            require(a.resolve() != b.resolve(), 'need separate builds')
            compiled_a = compiled(a, option, len(body))
            require(compiled_a == compiled(b, option, len(body)), 'builds disagree')
            obj, helpers, metadata = compiled_a
            require(obj == body and all(symbols['bodies'][k] == v for k, v in helpers.items()), 'compiler inputs')
            print(hex(start), 'two builds match object, fields, described helper bodies and unwind records')
        else:
            require(not args.write and not args.register, 'need compiler output')
            saved = json.loads((HERE / 'comparison.json').read_text())['records']
            metadata = next_unique(r['unwind'] for r in saved if r['start'] == start)
        require(metadata == unwind(image.data, start, len(body)), 'unwind mismatch')
        inputs[start] = dict(base=base, body=body, option=option, metadata=metadata)
    original = image.text
    trials = []
    try:
        for byte in (0, 255):
            image.text = bytearray(original)
            for start, end in SCOPES.items():
                image.text[start-image.text_va:end-image.text_va] = bytes([byte])*(end-start)
            trials.append(predict(image, symbols, windows, inputs))
    finally:
        image.text = original
    require(trials[0] == trials[1], 'prediction depends on measured text')
    proof, predictions = trials[0]
    old = json.loads((R.HERE / 'comparison.json').read_text())['records']
    updates, records, output = [], [], bytearray()
    print(R.WITNESS.SHA, 'paired table', hex(proof['table']), 'helper', hex(proof['helper']))
    for start, end in SCOPES.items():
        linked, sites = predictions[start]
        item = inputs[start]
        body, base, metadata = item['body'], item['base'], item['metadata']
        target = image.body(start, end)
        require(linked == target and R.digest(target) == base['target_body_sha256'], 'placed body differs')
        if start == START:
            require(len({s['destination'] - s['addend'] - 4 for s in sites[:11]}) == 1, 'jump section')
        i = next_unique(i for i, w in enumerate(old) if w['id'] == base['id'])
        prior = R.registered(base, old[i], i)
        p = old[i]['source_offset']
        previous = (R.HERE / 'placed.bin').read_bytes()[p:p+len(body)]
        missing, = old[i]['relocations']
        off = missing['offset']
        require(R.digest(previous) == old[i]['source_body_sha256'] and
                previous == linked[:off] + bytes(4) + linked[off+4:], 'prior comparison')
        alternatives = 0
        for site in sites:
            for dest in site['candidates']:
                if dest != site['destination']:
                    trial = bytearray(linked)
                    at = site['offset']
                    struct.pack_into('<i', trial, at, dest - start - at - 4)
                    require(trial != target, 'alternative destination')
                    alternatives += 1
        for idx in [0, len(linked)-1] + [s['offset'] for s in sites]:
            trial = bytearray(linked)
            trial[idx] ^= 1
            require(trial != target, 'corruption')
        require(linked[:-1] != target and linked + bytes(1) != target, 'length controls')
        raw = [sum(a == b for a, b in zip(code, target, strict=True)) for code in (body, previous, linked)]
        records.append(dict(start=start, end=end, id=base['id'], symbol=item['option']['symbol'],
                            object_sha256=R.digest(body), previous_sha256=R.digest(previous),
                            placed_sha256=R.digest(linked), source_offset=len(output),
                            raw_equal_bytes=raw, placements=sites, unwind=metadata))
        print(hex(start), hex(end), 'object, previous, placed raw bytes', raw)
        print('CFI bytes', metadata['cfi_bytes'], 'LSDA', metadata['lsda'])
        print('Stable 00/ff, rejected', alternatives, 'alternatives,', len(sites),
              'changed fields, both endpoints and +/-1 extent')
        note = '; paired Action visitor anchors variant table and error helper, unwind checked'
        window = dict(prior, prior_candidate=prior, relocations=None, evidence=REL+'/comparison.json',
                      boundary_basis=prior['boundary_basis']+note,
                      source=dict(path=REL+'/placed.bin', encoding='binary', offset=len(output),
                                  body_sha256=R.digest(linked)))
        updates.append((base['id'], window))
        output.extend(linked)
    doc = dict(target_sha256=R.WITNESS.SHA, witness=proof, records=records)
    for name, data in [('comparison.json', (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode()), ('placed.bin', output)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    if args.register:
        shard = ROOT / 'research/byte-windows/fp-action-wire.json'
        current = {w['id']: w for w in json.loads(shard.read_text())['windows']}
        for key, window in updates:
            require(current[key] in (window['prior_candidate'], window), 'registry changed')
        R.WITNESS.update_registry(REL, updates)
        registered = json.loads(shard.read_text())['windows']
        require(all(w in registered for _, w in updates), 'not registered')


if __name__ == '__main__':
    main()
