"""Rebuild the #115 comparisons, simulate the writers, run only independent binaries."""
import argparse
import json
import struct
import subprocess
from signature_pairs import extract, check_packet
from signature_replay import BUILD, ENTRIES, HERE, PARENTS, SHA, SUCCESS, TARGET, Writer, model, need, sha


def sample(v):
    # Zero through 64 significant hex digits, then a reversed nonrepeating pattern.
    width = v % 65
    r = (16**width - 1).to_bytes(32, 'little')
    s = (16**(64-width) - 1).to_bytes(32, 'little')
    if v >= 130:
        r = bytes((v+i) % 256 for i in range(32))
        s = r[::-1]
    return r+s+bytes([v])


def chunks(record, named):
    if len(record) != 65:
        raise ValueError('signature record must be 65 bytes, got %d' % len(record))
    # One item per fallible write. The error discriminant distinguishes marker/data.
    yield (b'\x83' if named else b'\x93'), 0
    for i, key in enumerate(b'rsv'):
        if named:
            yield b'\xa1', 0
            yield bytes([key]), 1
        if i == 2:
            v = record[-1]
            if v >= 128:
                yield b'\xcc', 0
            yield bytes([v]), int(v >= 128)
        else:
            text = hex(int.from_bytes(record[32*i:32*i+32], 'little')).encode()
            if len(text) < 32:
                yield bytes([160+len(text)]), 0
            else:
                yield b'\xd9', 0
                yield bytes([len(text)]), 1
            yield text, 1


def expected(record, named, cap, fail):
    buf, requests = b'', []
    for data, tag in chunks(record, named):
        size = len(buf)+len(data)
        if size > cap:
            req = max(size, 8, cap*2)
            requests.append((len(buf), req))
            if len(requests) == fail:
                return buf, (1 << 63, tag, 0x2600000003), cap, requests
            cap = req
        buf += data
    return buf, (SUCCESS,), cap, requests


def pairs(node, entry, rust, start, rows):
    observed, compiled = set(), set()
    for record, named, cap, fail, human in rows:
        args = ([record], named, cap, fail)
        actual = node.run(entry, *args, human=human)
        rebuilt = rust.run(start, *args, human=human, pad=0xa5)
        wanted = expected(record, named, cap, fail)
        need(actual == rebuilt == wanted, (args, actual, rebuilt, wanted))
        observed.update(node.cpu.seen)
        compiled.update(rust.cpu.seen)
        if actual[1] == (SUCCESS,):
            need((0x57d0250 in node.cpu.seen) == (entry == 0x53d7120 and record[64] >= 128),
                 'separate write_u8')
        yield actual
    for offset in (51, 101, 139, 165, 208, 231, 270, 292):
        need(entry+offset in observed and start+offset in compiled, 'untested call')


def parents(node, entry, cases):
    parent, first, rest = PARENTS[entry]
    for named in (0, 1):
        for count in (0, 1, 2, 15, 16):
            records = [sample((127+v) % 256) for v in range(count)]
            prefix = bytes([0x90 + count]) if count < 16 else b'\xdc\0\x10'
            body = b''.join(expected(r, named, 160, 0)[0] for r in records)
            for mode in (0, 1, 2):
                wire, status, _, _ = node.run(entry, records, named, 4096, parent=True,
                                               mode=mode, pad=mode)
                hits = node.cpu.seen
                need(parent in hits and (first in hits) == bool(mode and count)
                     and (rest in hits) == (count > int(bool(mode))), 'parent loop')
                need(status == (SUCCESS,) and wire == prefix+body, 'array framing')
            cases.append((records, named, wire))


def controls(node, entry):
    record = bytes(range(64)) + b'\x80'
    original = node.run(entry, [record], 1, 145)
    for field, old, wrong in [(0xde, 32, 0), (0xf7, 64, 63)]:
        addr = entry + field
        need(node.cpu.read_code(addr, 1) == bytes([old]), 'patch location')
        node.cpu.patches[addr] = wrong
        node.cpu.cache.clear()
        try:
            need(node.run(entry, [record], 1, 145) != original, 'undetected field corruption')
        finally:
            node.cpu.patches.clear()
            node.cpu.cache.clear()


def corpus(node, entry, rust, start):
    cases, vectors = [], ['named\trecord_hex\tencoded_hex']
    good = [(sample(v), named, 160, 0, 0) for named in (0, 1) for v in range(256)]
    for args, result in zip(good, list(pairs(node, entry, rust, start, good)), strict=True):
        record, named = args[:2]
        wire = result[0]
        vectors.append(f'{named}\t{record.hex()}\t{wire.hex()}')
        cases.append(([record], named, b'\x91'+wire))
    parents(node, entry, cases)
    controls(node, entry)
    probes = []
    for named in (0, 1):
        for v in (127, 128):
            record = bytes(range(64))+bytes([v])
            size = len(expected(record, named, 160, 0)[0])
            probes.extend((record, named, cap, 1, 0) for cap in range(size+1))
            probes.extend((record, named, 0, n, 1) for n in range(5))
        for v in (0, 1, 28, 29, 30, 64):
            probes.append((sample(v), named, 0, 0, 1))
    logs = ['named\trecord_hex\tcap\tfail\thuman\tresult_hex\tcapacity\trequests_at_len:size\tprefix_hex']
    for args, result in zip(probes, list(pairs(node, entry, rust, start, probes)), strict=True):
        record, named, cap, fail, human = args
        wire, status, capacity, req = result
        logs.append('\t'.join(map(str, (named, record.hex(), cap, fail, human,
                                       ','.join(map(hex, status)), capacity,
                                       ','.join(f'{n}:{size}' for n, size in req), wire.hex() or '-'))))
    return cases, '\n'.join(vectors)+'\n', '\n'.join(logs)+'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = Writer(model.load_image(TARGET, SHA))
    report = {'target': SHA, 'writers': {}}
    files = {}
    for kind, va in ENTRIES.items():
        paths = [BUILD/build/kind for build in ('first', 'second')]
        program = paths[0].read_bytes()
        need(program == paths[1].read_bytes(), 'repeat build')
        row, raw, rust = extract(kind, node.image, program)
        report['writers'][kind] = row
        files[kind+'.hex'] = raw.hex()+'\n'
        cases, vectors, logs = corpus(node, va, rust, row['source_start'])
        for path, text in [('vectors.tsv', vectors), ('growth.tsv', logs)]:
            need(files.setdefault(path, text) == text, 'different target traces')
        stdin = b''.join(bytes([len(rs), named])+b''.join(rs) for rs, named, _ in cases)
        reference = b''.join(struct.pack('<I', len(wire))+wire for _, _, wire in cases)
        for path in paths:
            need(subprocess.check_output([str(path)], input=stdin) == reference, 'Rust output')
        print(f'{kind} {va:#x} {sha(program)} {len(cases)} native cases, '
              f'{len(logs.splitlines())-1} growth cases, 30 parent traces, two rejected mutations')
    files['comparison.json'] = json.dumps(report, indent=2)+'\n'
    for path, text in files.items():
        dst = HERE/path
        if args.write:
            dst.write_text(text)
        need(dst.read_text() == text, 'record drift '+path)
    check_packet(node.image)
    print('PASS', SHA, sha(files['vectors.tsv'].encode()), sha(files['growth.tsv'].encode()))


if __name__ == '__main__':
    main()
