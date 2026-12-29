"""RE-012. Client deadline, unwinding and timer ownership in Linux node #115."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-012-node115-tcp-client'
sys.path.insert(0, str(PRIOR))
from check import CONNECT, DIAL, WRITE, child, image, inspect, reject
from verify import (SHA256, bind, compare, displacement, objects, require, select,
                    sha, stable)

CLIENT, WRAPPER, MEASURE = 0x5a5b2e0, 0x5a485d0, 0x5a47e40
TIMEOUT, SLEEP, TIMER = 0x5a419f0, 0x5a423a0, 0x5a52490
SOCKET, LOCAL, DRIVER = 0x5a41f10, 0x5a4f0e0, 0x5cf1ce0
FREE, RESUME, ABORT = 0x64df4a0, 0x63f0a50, 0x64df4c0
HANDLES = [0x64dfdc8, 0x64dfdb8]
OPERANDS = {
    CLIENT: [SOCKET, FREE, TIMEOUT, FREE, RESUME],
    WRAPPER: [SOCKET, SOCKET, TIMEOUT, RESUME],
    MEASURE: [TIMEOUT, SOCKET, RESUME],
    TIMEOUT: [SOCKET, *HANDLES, TIMER, TIMER, ABORT, SLEEP, RESUME, ABORT],
    SLEEP: [*HANDLES, TIMER, TIMER, RESUME, ABORT],
    LOCAL: HANDLES,
    DRIVER: HANDLES,
}


def observe(im):
    prior = inspect(im)
    # Retain the previous bounds, switch and family checks. Avoid duplicating
    # the unrelated queue and connection setup spans.
    rel = im.relative()
    out = dict(target_sha256=SHA256, tables=[row for row in prior['tables']
               if CONNECT <= row['pc'] < DIAL], checks=[], calls=[], records=[])
    mutations = 0

    def fixed(pc, expected):
        nonlocal mutations
        if isinstance(expected, str):
            expected = bytes.fromhex(expected)
        raw = im.read(pc, len(expected))

        def check(data):
            require(data == expected, f'field {pc:#x}')

        check(raw)
        for index in range(len(raw)):
            reject(check, raw, index)
        mutations += len(raw)
        out['checks'].append(dict(pc=pc, bytes=raw.hex()))

    def call(pc, dest, slot=None):
        nonlocal mutations
        op = b'\xe8' if slot is None else b'\xff\x15'
        raw = im.read(pc, len(op)+4)

        def check(data):
            addr = displacement(pc, data, len(op))
            require(data.startswith(op) and (addr == dest if slot is None else
                    addr == slot and rel.get(addr) == dest), f'call {pc:#x}')

        check(raw)
        reject(check, raw, 0)
        reject(check, raw, len(op))
        mutations += 2
        out['calls'].append(dict(pc=pc, fde=im.fde(pc), code=raw.hex(),
                                 slot=slot, target=im.exact_fde(dest)))

    for pc, addr, line, col in [
        (0x5ab292f, 0x64b8148, 35, 15), (0x5ab3263, 0x64b8148, 35, 15),
        (0x59f8398, 0x64b8148, 35, 15), (0x5ab2cd9, 0x64b81d8, 24, 16),
        (0x5ab2cf7, 0x64b8160, 33, 16), (0x5ab3824, 0x64b81f0, 16, 16),
        (0x5ab3865, 0x64b8160, 33, 16), (0x59f91c6, 0x64b81f0, 16, 16),
        (0x59f920e, 0x64b8160, 33, 16),
    ]:
        fixed(pc, b'\x48\x8d\x3d'+struct.pack('<i', addr-pc-7))
        require(im.location(addr, rel) == ('base/src/lu.rs', line, col), 'lu Location')
        fixed(addr+8, struct.pack('<QII', 14, line, col))
    # Capture the inlined read arm in addition to the two entire client FDEs.
    start, end = 0x59f8172, 0x59f8769
    require(im.fde(start) == im.fde(end-1), 'RPC caller')
    out['rpc'] = dict(start=start, end=end, fde=im.fde(start), code=im.read(start, end-start).hex())
    fixed(0x5ab2841, '66c783ca0300000000c683c903000001')
    fixed(0x5ab2873, 'f20f1183c00300000f1083a80300000f1183880300000fb683cb0300008883c8030000')
    fixed(0x5ab2946, '488d8a40020000488db260010000a801480f45ce81b99000000000ca9a3b')
    fixed(0x5ab2ab8, 'c683ca03000003c683d003000003c683d803000003')
    fixed(0x5ab2be4, 'c683c903000000c683ca03000001c683d003000001')
    fixed(0x5ab3174, '66c783e20a0000000140b501c683e10a000001')
    fixed(0x5ab31be, '4088abe00a0000')
    fixed(0x59f829b, '6641c785822500000001')
    fixed(0x59f82f2, '41889d80250000')
    for pc in (0x5ab289b, 0x5ab28e8, 0x5ab2b9b,
               0x5ab31cf, 0x5ab321c, 0x5ab36e6, 0x59f82fe, 0x59f834e, 0x59f8677):
        call(pc, 0x5c842e0)
    for pc in (0x5ab28b5, 0x5ab31e9, 0x59f831a):
        call(pc, 0x15ed960, 0x64e0f70)
    for pc in (0x5ab2aae, 0x5ab35f0, 0x59f8552):
        call(pc, 0x5ce94c0, 0x64e1358)
    call(0x5ab2afd, TIMEOUT)
    call(0x5ab3670, 0x5a44d30)
    call(0x59f85dc, 0x5a3fbc0)
    for pc, branch in [(0x5ab2b02, '4183fe037556'), (0x5ab3675, '41f6c7017459'),
                       (0x59f85eb, '4939c4756c')]:
        fixed(pc, branch)
    for pc in (0x5ab2b51, 0x5ab36c4, 0x59f8637):
        call(pc, 0x5aa9050)
    for pc in (0x5ab2bc4, 0x5ab3721, 0x59f86b2):
        call(pc, 0x5c84210)

    # Outer poll cleanup, inner unwind, and the concrete Tokio destruction graph.
    call(0x5a7fc2d, CLIENT)
    call(0x5ab2d9f, TIMEOUT)
    call(0x5ab2db3, DRIVER)
    fixed(0x5ab2df6, 'c683ca030000024c89ff')
    call(0x5ab2e00, MEASURE)
    fixed(0x5ab2e05, '488b442420c60002488b7c2428')
    call(0x5ab2e12, WRAPPER)
    for pc in (0x5a5b35d, 0x5a48626, 0x5a47e54):
        call(pc, TIMEOUT)
    call(0x5a41a07, SOCKET)
    call(0x5a41a65, SLEEP)
    call(0x5a41a52, TIMER)
    call(0x5a423ed, TIMER)
    fixed(0x5a52494, '833f027449')
    call(0x5a5249c, 0x5ceafd0, 0x64dfe40)
    fixed(0x5a524cb, '488b43304885c0740e')
    call(0x5a524f5, LOCAL)
    out['mutations'] = mutations
    return out


def built(directory):
    app = objects(directory, 'deadlines', 'deadlines')
    tokio = objects(directory, 'deadlines', 'tokio')
    connect = select(app, 'Client7connect28', 0)
    write = select(app, 'Client5write28', 0)
    guard = child(connect, app, 'timeout..Timeout$LT$net_utils..tcp..client')
    timer = child(guard, app, 'Option$LT$tokio..runtime..Timer')
    constructor = child(connect, app, 'time7timeout7timeout')
    handle = 'drop_in_place$LT$tokio..runtime..scheduler..Handle'
    items = {
        CLIENT: select(app, 'client..Client..connect..', 0),
        WRAPPER: child(connect, app, 'deadline..connect$LT$'),
        MEASURE: child(connect, app, 'deadline..measure$LT$core..result..Result$LT$net_utils'),
        TIMEOUT: guard,
        SLEEP: child(guard, app, 'sleep..Sleep$GT$'),
        LOCAL: child(timer, app, handle),
        DRIVER: child(constructor, tokio, handle),
        SOCKET: child(guard, app, 'stream..TcpStream..connect$LT$core..net..socket_addr..SocketAddr'),
        DIAL: select(app, 'Stream$GT$7connect28', 0),
        CONNECT: connect, WRITE: write,
        TIMER: timer,
        0x5aa9050: child(connect, app, '9__private10format_err'),
        0x5ce94c0: select(tokio, '7timeout10poll_delay', 0),
        0x5a47f20: child(write, app, 'deadline..transfer$LT$'),
        0x5a44d30: child(write, app, 'timeout..Timeout$LT$net_utils..tcp..asynchronous'),
    }
    require(items[LOCAL][0] != items[DRIVER][0], 'two distinct scheduler handle copies')
    return items, app+tokio


def replay(directory):
    im = image()
    out = observe(im)
    items, group = built(directory)
    old = {r['start']: r for r in json.loads((PRIOR / 'records.json').read_text(encoding="utf-8"))['records']}
    previous = old[CLIENT]
    require(previous['source_size'] == 198 and previous['comparison']['raw_equal_bytes'] == 32,
            'earlier cancellation control')
    out['prior_client_drop_sha256'] = previous['source_body_sha256']
    chunks, pos = [], 0
    for pc, (obj, name, sec, code) in items.items():
        _, end = im.exact_fde(pc)
        target = im.read(pc, end-pc)
        rel = list(obj.rela(sec))
        rows = [dict(offset=i, kind=k, addend=a) for i, k, a, _ in rel]
        result = compare(code, target, rows) if len(code) == len(target) else None
        record = dict(start=pc, end=end, target=target.hex(), target_body_sha256=sha(target),
                      source_body_sha256=sha(code), source_offset=pos, source_size=len(code),
                      symbol=stable(name), relocations=rows, comparison=result)
        if pc in OPERANDS:
            require(result and result['relocation_qualified'], f'code {pc:#x}')
            bindings, masked = [], set()
            for expected, relocation in zip(OPERANDS[pc], rel, strict=True):
                off, kind, addend, symbol = relocation
                require(kind in (4, 9) and addend == -4, 'rel32')
                masked.update(range(off, off+4))

                def check(raw):
                    require(displacement(pc, raw, off) == expected, 'redirected cleanup')

                check(target)
                reject(check, target, off)
                binding = bind(im, pc, target, obj, sec, relocation, group)
                if expected in items:
                    require(stable(symbol[0]) == stable(items[expected][1]), 'cleanup callee')
                bindings.append(binding)
            for i in set(range(len(code))) - masked:
                reject(lambda raw: require(compare(code, raw, rows)['relocation_qualified'],
                                            'changed body'), target, i)
            record['bindings'] = bindings
        elif pc in (SOCKET, DIAL):
            require(result and result['relocation_qualified'] and target.hex() == old[pc]['target']
                    and sha(code) == old[pc]['source_body_sha256']
                    and rows == old[pc]['relocations'], 'earlier connector')
            for match, r in zip(old[pc]['bindings'], rel, strict=True):
                bound = bind(im, pc, target, obj, sec, r, group)
                require(bound['operand'] == match['operand'], 'connector binding')
                if 'offsets' in match:
                    require(bound['offsets'] == match['offsets'], 'connector switch')
            record['previously_counted'] = True
        else:
            require(result is None, 'recheck mismatch')
        chunks.append(code.hex()+'\n')
        pos += len(code)
        out['records'].append(record)
    return out, ''.join(chunks)


def check_build(report, source):
    prior = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    chunks = (HERE / 'rebuilt.hex').read_text(encoding="utf-8").splitlines(keepends=True)
    if source != ''.join(chunks):
        # Keep the original client rebuild. Only its write poll changed
        # when the disconnected diagnostic adopted the two limited writers.
        new = HERE.parent / 'RE-012-node115-client-diagnostics'
        update = json.loads((new / 'records.json').read_text(encoding="utf-8"))['records'][0]
        index, = (i for i, r in enumerate(prior['records']) if r['start'] == WRITE)
        old = prior['records'][index]
        require(update['start'] == WRITE and update['target'] == old['target']
                and update['source_offset'] == 0 and update['comparison'] is None, 'write poll')
        shift = update['source_size'] - old['source_size']
        for key in ('source_size', 'source_body_sha256', 'relocations'):
            old[key] = update[key]
        for r in prior['records'][index+1:]:
            r['source_offset'] += shift
        chunks[index] = (new / 'rebuilt.hex').read_text(encoding="utf-8").splitlines(keepends=True)[0]
    require(json.loads(json.dumps(report)) == prior, 'records.json differs')
    require(source == ''.join(chunks), 'rebuilt.hex differs')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    report, source = replay(args.directory)
    check_build(report, source)
    print(SHA256, len(report['calls']), 'calls,', report['mutations'], 'mutations')
    for row in report['records']:
        c = row['comparison']
        print(hex(row['start']), row['end']-row['start'], row['source_size'],
              (c['raw_equal_bytes'], c['non_relocation_bytes'],
               c['non_relocation_difference_offsets']) if c else 'extent mismatch')
