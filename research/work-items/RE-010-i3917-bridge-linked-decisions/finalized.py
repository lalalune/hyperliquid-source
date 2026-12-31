"""RE-010 #3917. A partial comparison for the withdrawal tracker in the decision build."""
import argparse
import io
import json
from pathlib import Path
import tempfile

from elftools.elf.elffile import ELFFile

from linked import (HERE, ROOT, RESUME, WRAPPERS, Image, build, calls, check_frame,
                    digest, drop_symbol, integrated, metadata, pc_rela, reject, relocs,
                    require, v)
from compare import CALLER, SITE, TRACKER, analyze, shape
from result import LENGTH, byte_compare, linked, schedule


def measure(source, target, pc, rows):
    require(len(source) == len(target) == LENGTH and len(rows) == 36, 'extent or count')
    require(linked(source, pc, rows, 'probe_va') and linked(target, TRACKER, rows, 'target_va'),
            'redirected operand')
    result = byte_compare(source, target, rows)
    offsets = result['non_relocation_difference_offsets']
    require(offsets == list(range(0xa92, 0xabb, 8)), 'residual offsets')
    require([target[j] for j in offsets] == [32, 224, 16, 208, 24, 216]
            and [source[j] for j in offsets] == [16, 208, 24, 216, 32, 224], 'stack displacements')
    return result


def references(left, right, pc, text, syms, external_policy):
    previous = json.loads((integrated.HERE/'result.json').read_text())
    require(previous['target_sha256'] == v.SHA and previous['target']['fields'] == left['fields'],
            'prior node walk')
    rows, destinations = [], {}
    for x, y, old in zip(left['fields'], right['fields'], previous['probe']['fields'], strict=True):
        off, kind, t, a = x['offset'], x['kind'], x['destination'], y['destination']
        require((off, kind) == (y['offset'], y['kind']), 'field alignment')
        require(destinations.setdefault(t, a) == a, 'inconsistent binding')
        name = integrated.counterpart(t, old['meaning'])
        if t == 0x36d3a40:
            name = drop_symbol(t)
            if external_policy:
                name = name.replace('node115_error_drop..NoVoter', 'hard_quorum_policy..NoVoter')
        if t == 0x6468b38:
            name = 'src/main.rs:305:14'
        require(y['meaning'] == name, 'probe binding '+y['meaning'])
        k, add, idx = text[pc+off]
        symbol = syms.get_symbol(idx).name
        require(k == kind, 'RELA kind')
        if kind == 9:
            require((add, symbol) == (-4, name), 'GOT binding')
        elif t == RESUME:
            require((k, add, symbol) == (4, -4, '_Unwind_Resume'), 'resume binding')
        else:
            pc_rela(text, syms, pc+off, a-pc-off-4, k)
        rows.append(dict(offset=off, width=4, kind=k, addend=add, symbol=symbol,
                         target_va=t, probe_va=a, target_reference=x['meaning'], probe_reference=name))
    return rows


def examine(node, data, *, external_policy=False):
    image = Image(data, False)
    pc, = [a for a, (name, _) in image.symbols.items() if name == 'a368c5b0']
    caller, = [a for a, (name, _) in image.symbols.items() if name == WRAPPERS[CALLER]]
    require(image.symbols[pc][1] == LENGTH, 'symbol length')
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    require(calls(node, CALLER, TRACKER) == [SITE], 'caller site')
    site, = calls(image, caller, pc)
    require(site-caller == SITE-CALLER, 'probe caller site')
    addend = pc_rela(text, syms, site+1, pc-site-5, 4)
    left, right = analyze(node, TRACKER, LENGTH), analyze(image, pc, LENGTH)
    require(shape(left) == shape(right), 'control transfers or landing edges')
    x, starts = metadata(node, TRACKER, LENGTH)
    y, other = metadata(image, pc, LENGTH)
    check_frame(x, y)
    require(starts == other, 'instruction boundaries')
    rows = references(left, right, pc, text, syms, external_policy)
    source, target = image.read(pc, LENGTH), node.read(TRACKER, LENGTH)
    result = measure(source, target, pc, rows)
    for i in range(LENGTH):
        bad = bytearray(source)
        bad[i] ^= 1
        reject(measure, bad, target, pc, rows)
    for i in range(len(rows)):
        reject(measure, source, target, pc, rows[:i]+rows[i+1:])
    reject(measure, source[:-1], target, pc, rows)
    for record, code in ((x, target), (y, source)):
        record.update(schedule=schedule(code), sha256=digest(code))
        for off in result['non_relocation_difference_offsets']:
            bad = bytearray(code)
            bad[off] ^= 8
            reject(schedule, bad)
    a, b = x['schedule'], y['schedule']
    require(a['frontier'] == b['frontier'] and a['frontier'][0][:3] == [0xabe, 'rcx', 'lea'],
            'overwrite at first successor')
    require([k for k in a['exit_values'] if a['exit_values'][k] != b['exit_values'][k]] == ['rcx'],
            'scratch difference')
    return source, dict(target_sha256=v.SHA, caller=CALLER, site=SITE, probe_caller=caller,
                        probe_site=site, call_addend=addend, instructions=len(starts), node=x, probe=y,
                        relocations=rows, comparison=result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(target) == v.SHA, 'target digest')
    node = Image(target, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        first, second = [examine(node, build(Path(directory)/run, finalized=True)) for run in ('a', 'b')]
    require(first == second, 'build drift')
    body, record = first
    for suffix, data in [('bin', body), ('json', (json.dumps(record, indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/('finalized.'+suffix)
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, 'comparison drift')
    c = record['comparison']
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    print('Two identical partial comparisons at', hex(TRACKER), c['raw_equal_bytes'], '/', LENGTH,
          'raw equal, six differences outside 36 RELA.')
    print('Rejected 3529 single-byte changes, 36 omissions, one truncation and 12 stack displacements.')


if __name__ == '__main__':
    main()
