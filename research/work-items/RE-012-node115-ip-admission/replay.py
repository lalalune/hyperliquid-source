"""Re-read the #115 ELF, then compare complete IP admission and cleanup functions."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-tcp-stream-polls'))
from verify import (SHA256, Object, compare, displacement, load_image, require,
                    select, sha, stable, summarize)

PATH = b'net_utils/src/ip_semaphore.rs'
CASES = [
    (0x4770f40, 'ip_admission', '4Pool17try_acquire_owned'),
    (0x47707a0, 'ip_admission', 'drop_in_place$LT$tokio..sync..semaphore..OwnedSemaphorePermit$GT$'),
    (0x5ce88c0, 'tokio', '9drop_slow'),
    (0x47710e0, 'ip_admission', '11IpSemaphore3new'),
    (0x4774c50, 'ip_admission', '8LockSite3run'),
    (0x47849c0, 'ip_admission', '5PerIp13timed_acquire'),
    (0x476c260, 'ip_admission', '5prune'),
    (0x154ce40, 'ip_admission', '7Cadence4tick'),
    (0x1629690, 'chrono', '3Utc3now'),
    (0x5ce5310, 'tokio', '18add_permits_locked'),
]
CALLS = {
    0x47710e0: [0x2afa224, 0x5a5e3a2, 0x5a5e3c6],
    0x4770f40: [0x2afa691, 0x5a60136],
    0x4774c50: [0x4770fe7],
    0x47707a0: [0x47710c6],
    0x5ce5310: [0x477106e, 0x47707cc],
    0x154c700: [0x477127b],
    0x47849c0: [0x4774e09, 0x4774e4f],
    0x1629690: [0x4784a99],
    0x154ce40: [0x4784aa8],
    0x15ed960: [0x154ce88],
    0x162a9a0: [0x154cee3],
    0x16290d0: [0x154cf4f],
    0x476c260: [0x4784abd],
    0x476bf70: [0x4784ae0],
    0x476fb90: [0x4784aee],
    0x476aea0: [0x476c302],
    0x4765b30: [0x476c453, 0x476c4f6],
    0x1562120: [0x4784c35],
    0x5ce88c0: [0x477101a, 0x4771083, 0x47710b0, 0x4784b66],
}
# Independent of the ELF displacements. Check both sides of all 19 operands.
TARGETS = {
    '8LockSite3run': 0x4774c50,
    '9drop_slow': 0x5ce88c0,
    '18add_permits_locked': 0x5ce5310,
    '9lock_slow': 0x5bb59d0,
    '16panic_in_cleanup': 0x1680cab,
    'OwnedSemaphorePermit$GT$': 0x47707a0,
    '_Unwind_Resume': 0x63f0a50,
    '_rjem_sdallocx': 0x635de30,
}


def read(im, pc, size):
    at = im.offset(pc)
    return im.blob[at:at+size]


def callers(im):
    refs = []
    for dest, sites in CALLS.items():
        for pc in sites:
            insn = read(im, pc, 6)
            if insn[0] == 0xe8:
                insn = insn[:5]
                operand = displacement(pc, insn, 1)
            else:
                require(insn[:2] == b'\xff\x15', f'indirect call {pc:#x}')
                operand = displacement(pc, insn, 2)
            require(im.relative().get(operand, operand) == dest, f'callee {pc:#x}')
            refs.append(dict(pc=pc, caller=im.fde(pc), operand=operand, callee=im.exact_fde(dest),
                             instruction=insn.hex()))
    return refs


def pools(im):
    rows = []
    for pc, name, limit, local in [(0x2afa20d, 'consensus_rpc', 32, 4),
                                  (0x5a5e38b, 'gossip_rpc', 16, 2),
                                  (0x5a5e3af, 'gossip_rpc_reserved_parent', 2, 2)]:
        insn = read(im, pc, 23)
        require(insn[:3] == b'\x48\x8d\x0d', 'metric name LEA')
        address = displacement(pc, insn, 3)
        require(insn[7:] == struct.pack('<BIBI2sI', 0xbe, limit, 0xba, local, b'\x41\xb8', len(name)),
                'constructor arguments')
        require(pc + 23 in CALLS[0x47710e0] and read(im, address, len(name)) == name.encode(), 'pool name')
        rows.append(dict(pc=pc, name=name, address=address, capacity=limit, per_ip=local, data=insn.hex()))
    return rows


def sites(im):
    rows = []
    for pc, end in [
        (0x47710fb, 0x4771108), (0x4771125, 0x4771179), (0x4771179, 0x4771184),
        (0x4771300, 0x4771312), (0x154c718, 0x154c741), (0x4774c6c, 0x4774c83),
        (0x47849ec, 0x4784a1a), (0x4784a94, 0x4784af3), (0x4784af3, 0x4784b7b),
        (0x4784b7b, 0x4784ba9), (0x4784bfc, 0x4784c3b), (0x476bfcf, 0x476bfe6),
        (0x476bf9a, 0x476bfa4), (0x476c066, 0x476c06d), (0x476fbcf, 0x476fbde),
        (0x476fc09, 0x476fc17), (0x476aefe, 0x476af0a), (0x4765ba6, 0x4765bb6),
        (0x476c307, 0x476c323), (0x476c45f, 0x476c47b), (0x154ce40, 0x154cfe0),
        (0x15ed960, 0x15ed96e), (0x15eda39, 0x15edaae),
    ]:
        extent = im.fde(pc)
        require(extent[1] >= end, 'fragment outside FDE')
        rows.append(dict(pc=pc, fde=extent, data=read(im, pc, end-pc).hex()))
    require(struct.unpack('<d', read(im, 0x477116c, 8)) == (60.0,), 'interval')
    require(struct.unpack('<d', read(im, 0x4771302, 8)) == (0.8,), 'threshold')
    require(struct.unpack('<iII', read(im, 0x4679d0, 12)) == (2147473118, 86399, 999999999), 'maximum')
    require(im.location(0x6496560, im.relative()) == (PATH.decode(), 28, 35), 'constructor site')
    for pc, expected in [(0x4770f86, 'f0490fb14f30'), (0x4784b1e, 'f0480fb15130'),
                         (0x154cfb4, '7208'), (0x154c73c, 'c644244000'),
                         (0x476c469, '4883f8200f92c2'), (0x476c066, '49837f183f764c')]:
        require(read(im, pc, len(expected)//2).hex() == expected, f'site {pc:#x}')
    return rows


def binding(im, pc, body, obj, rel):
    off, kind, add, (name, sec, val, _, _) = rel
    require(kind in (2, 4, 9) and add == -4, 'unexpected relocation')
    dest = displacement(pc, body, off)
    row = dict(offset=off, symbol=stable(name), operand=dest)
    if kind == 2:
        if dest == 0x432e0f:
            require(obj.data[sec][val:val+len(PATH)] == read(im, dest, len(PATH)) == PATH, 'source path')
            row['path'] = PATH.decode()
        else:
            require(dest == 0x6496548, 'unexpected Location')
            path, line, column = im.location(dest, im.relative())
            require((path, line, column) == (PATH.decode(), 37, 51), 'target Location')
            require(obj.data[sec][val+8:val+24] == struct.pack('<QII', len(PATH), line, column), 'line, column')
            (at, tag, delta, (_, path_sec, index, _, _)), = obj.rela(sec)
            require(at == val and tag == 1 and obj.data[path_sec][index+delta:index+delta+len(PATH)] == PATH,
                    'object Location path')
            row['location'] = [path, line, column]
    else:
        expected, = [address for fragment, address in TARGETS.items() if fragment in name]
        target = im.relative()[dest] if kind == 9 else dest
        require(target == expected, f'wrong binding {name} {target:#x}')
        row['target'] = target
    return row


def controls(im, start, obj, code, body, rel, masks):
    for pc in [0x4770f86, 0x4770fb8, 0x4770fe5]:
        bad = bytearray(body)
        bad[pc-start] ^= 1
        require(not compare(code, bad, masks)['relocation_qualified'], 'instruction mutation')
    for index in [1, 2]:
        bad = bytearray(body)
        bad[rel[index][0]] ^= 1
        require(compare(code, bad, masks)['relocation_qualified'], 'expected displacement mask')
        try:
            binding(im, start, bad, obj, rel[index])
        except ValueError:
            continue
        raise ValueError('mutated operand accepted')


def replay(directory):
    im = load_image()
    deps = directory / 'release/deps'
    root, = (p.name for p in deps.glob('ip_admission-????????????????') if p.samefile(deps.parent/'ip-admission'))
    groups = {}
    result = dict(target_sha256=SHA256, pools=pools(im), calls=callers(im), sites=sites(im),
                  max_datetime=read(im, 0x4679d0, 12).hex(), records=[])
    offset, chunks = 0, []
    for start, crate, fragment in CASES:
        if crate not in groups:
            prefix = root + '.' + crate + ('.' if crate == 'ip_admission' else '-')
            groups[crate] = [Object(p) for p in sorted(deps.glob(prefix + '*.o'))]
        obj, name, sec, code = select(groups[crate], fragment, start)
        _, end = im.exact_fde(start)
        body = read(im, start, end-start)
        record = dict(start=start, end=end, crate=crate, symbol=stable(name), source_offset=offset,
                      source_size=len(code), source_body_sha256=sha(code), target_body_sha256=sha(body))
        if len(code) == len(body):
            rel = list(obj.rela(sec))
            masks = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in rel]
            metrics = compare(code, body, masks)
            require(metrics['relocation_qualified'], 'instruction mismatch')
            record.update(comparison=metrics, relocations=masks, bindings=[binding(im, start, body, obj, r) for r in rel])
            if start == 0x4770f40:
                controls(im, start, obj, code, body, rel, masks)
        else:
            require(start not in (0x4770f40, 0x47707a0, 0x5ce88c0), 'unexpected length')
            record['comparison'] = None
        result['records'].append(record)
        chunks.append(code.hex() + '\n')
        offset += len(code)
    result['summary'] = summarize([r['comparison'] for r in result['records'] if r['comparison']])
    return result, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = replay(args.directory)
    for path, data in [('records.json', json.dumps(report, indent=2) + '\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / path).write_text(data, encoding="utf-8")
        else:
            require(data == (HERE / path).read_text(encoding="utf-8"), path + ' differs')
    print(SHA256, report['summary'])
    print(len(report['calls']), 'calls, 3 instruction and 2 displacement mutation controls passed')
    print('Extent differences:', [(hex(r['start']), r['source_size'], r['end']-r['start'])
                                 for r in report['records'] if r['comparison'] is None])
