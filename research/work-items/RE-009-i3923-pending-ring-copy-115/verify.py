#!/usr/bin/env python3
"""RE-009 #3923: compare the pending-height ring step 0x57d3eb0 of node #115 with the harness. MIT.

verify.py                 recheck the saved packet against the node (no build)
verify.py --rebuild DIR   also build twice below DIR, compare with the saved packet and run the source controls
verify.py --write DIR     build below DIR and save the packet

Nothing is executed except rustc and cargo. The library that cargo links is never loaded.
"""
import argparse, hashlib, json, os, shutil, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(HERE.parent / 'RE-009-abci-replay-timers'))
import measure as replay  # noqa: E402
from measure import require, unwind  # noqa: E402

START, SIZE, QUORUM, GROWTH = 0x57D3EB0, 1565, 0x53779C0, 0x64E5120
PLAIN = 0x57D44D0    # the ring step with the whole row dropped out of line
CALLER, SITES = 0x57F14A0, (0x68, 0xFD)


def destinations():
    """(relocation type, part of the symbol, node address) for each field, in order."""
    rows = replay.destinations(False, QUORUM, GROWTH)
    rows[rows.index((4, 'timers..Row', 0x57D8F70))] = (4, 'timers..Payload', 0x57E5B20)
    return rows


def build(out, features=('payload_drop',), change=None):
    """Return {'ring': (name, body, fields, frame, pool), 'tree': ...} of the ThinLTO objects."""
    out = Path(out).resolve()
    harness = HERE / 'harness'
    if change:                      # source control: a changed copy at the same depth, so that the paths still hold
        harness = HERE / 'control'
        shutil.rmtree(harness, ignore_errors=True)
        shutil.copytree(HERE / 'harness', harness, ignore=shutil.ignore_patterns('target'))
        src = harness / 'src/lib.rs'
        text = src.read_text()
        require(text.count(change[0]) == 1, change)
        src.write_text(text.replace(*change))
    try:
        env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-Csave-temps -Awarnings')
        cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j4', '--target-dir', str(out)]
        subprocess.run(cmd + (['--features', ','.join(features)] if features else []), cwd=harness, env=env, check=True)
    finally:
        if change:
            shutil.rmtree(harness)
    deps = out / 'release/deps'
    own = sorted(deps.glob('timers.timers.*.rcgu.o'))
    objects = own + sorted(deps.glob('timers.support-*.rcgu.o'))
    result = {}
    for key, token in (('tree', 'ExtractIf'), ('ring', 'ring')):
        (name, code, fields), = [f for f in replay.functions(own, token) if key == 'tree' or f[0] == 'ring']
        pool, frame, home = {}, None, None
        for path in objects:
            obj = unwind.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                if name in names:
                    require(frame is None and size == len(code), 'extent')
                    frame, home = obj.frame(sec, off), path
        for path in objects:
            with path.open('rb') as fp:
                elf = replay.ELFFile(fp)
                for sym in elf.get_section_by_name('.symtab').iter_symbols():
                    if isinstance(sym['st_shndx'], int) and (
                            sym.name.startswith('anon.') or path == home and sym.name.startswith('.LCPI')):
                        data = elf.get_section(sym['st_shndx']).data()
                        pool[sym.name] = data[sym['st_value']:][:sym['st_size'] or 8]
        result[key] = (name, code, fields, frame, pool)
    return result


def outside(code, fields, native):
    """Offsets that differ outside the relocation fields, or None for a different length."""
    if len(code) != len(native):
        return None
    skip = {r['offset'] + i for r, _ in fields for i in range(4)}
    return [i for i, (x, y) in enumerate(zip(code, native)) if x != y and i not in skip]


def check_unwind(image, frame, a):
    target = image.frame(a)
    require(frame['personality'] == 'rust_eh_personality' and target['personality'] == '0x5cad7b0', 'personality')
    status = unwind.cause(dict(frame, personality=target['personality']), target)
    require(status in ('equal', 'padding') and frame['sites'] == target['sites'], status)
    require('lsda' in unwind.differences(dict(frame, lsda=frame['lsda'][:-1]), target), 'shortened LSDA accepted')
    return status


def record(t, image, item):
    name, code, fields, frame, _ = item
    native = t.body(START)
    require(len(native) == SIZE and outside(code, fields, native) == [], 'body')
    bindings = replay.bind(t, START, item, destinations())
    return code, dict(
        target_sha256=replay.SHA, start=START, end=START + SIZE, body_sha256=hashlib.sha256(code).hexdigest(),
        target_body_sha256=hashlib.sha256(native).hexdigest(),
        raw_equal_bytes=sum(x == y for x, y in zip(code, native)), unwind=check_unwind(image, frame, START),
        # Symbol hashes depend on the checkout path, so the saved role is the part that the binding check names.
        relocations=[dict(offset=b['offset'], type=b['kind'], addend=b['addend'], role=role, node=b['effective_va'])
                     for b, (_, role, _) in zip(bindings, destinations(), strict=True)])


def saved(t):
    doc = json.loads((HERE / 'records.json').read_text())
    code, native = (HERE / 'body.bin').read_bytes(), t.body(START)
    fields = [(r, r['role']) for r in doc['relocations']]
    require((doc['target_sha256'], doc['start'], doc['end']) == (replay.SHA, START, START + SIZE), 'identity')
    require(doc['body_sha256'] == hashlib.sha256(code).hexdigest(), 'body digest')
    require(doc['target_body_sha256'] == hashlib.sha256(native).hexdigest(), 'node digest')
    require(outside(code, fields, native) == [], 'saved body')
    require(doc['raw_equal_bytes'] == sum(x == y for x, y in zip(code, native)), 'raw count')
    refs = replay.refs(t, START)
    require({r['offset']: int(r['node'], 16) for r in doc['relocations']} == refs, 'node operands')
    require([(r['type'], r['role'], int(r['node'], 16)) for r in doc['relocations']] == destinations(), 'roles')
    masked = {r['offset'] + i for r in doc['relocations'] for i in range(4)}
    for i in set(range(SIZE)) - masked:
        bad = bytearray(code)
        bad[i] ^= 1
        require(outside(bad, fields, native) == [i], ('flipped byte accepted', i))
    for off in (-1, 1):
        require(outside(code, fields, t.read(START + off, SIZE)), 'moved extent accepted')
    calls = replay.refs(t, CALLER)
    require(all(calls[s] == START for s in SITES), 'caller')
    return doc


def controls(t, image, root, item):
    """The two parts of the source that decide the last bytes, and three changes of meaning."""
    native = t.body(START)
    row = build(root / 'row', features=())
    require(len(row['ring'][1]) == 1562 and outside(*row['ring'][1:3], t.body(PLAIN)) == [], 'ring step 0x57d44d0')
    print('control without payload_drop: 1562 bytes, equal to 0x57d44d0 and not to 0x57d3eb0')
    for tag, change in [('map move', ('match hop(m)', 'match m')), ('digest move', ('hop(digest)', 'digest')),
                        ('budget', ('*s.count < *s.budget', '*s.count <= *s.budget')),
                        ('due time', ('*s.now >= advance(t, *s.delay)', '*s.now > advance(t, *s.delay)'))]:
        _, code, fields, _, _ = build(root / 'control', change=change)['ring']
        diff = outside(code, fields, native)
        require(diff is None or diff, tag)
        print('control', tag, 'rejected:', f'{len(code)} bytes' if diff is None else f'{len(diff)} bytes differ')
    changed = build(root / 'control', change=('advance(t, 60.)', 'advance(t, 61.)'))['ring']
    require(changed[1] == item[1], 'the constant is not in the text')
    try:
        replay.bind(t, START, changed, destinations())
    except ValueError as exc:
        require('literal' in str(exc), exc)
        print('control 61 seconds rejected by the constant pool')
    else:
        raise ValueError('61 seconds accepted')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--rebuild', type=Path, metavar='DIR')
    p.add_argument('--write', type=Path, metavar='DIR')
    a = p.parse_args()
    t = replay.Target()
    require(replay.sha(t.data) == replay.SHA, 'wrong target')
    image = unwind.Image(t.data)
    require(all(t.relative[k] == v for k, v in replay.RELATIVE.items()), 'relative relocations')
    require(t.read(0x459718, 8) == struct.pack('<d', 60.0), '60 seconds')
    if a.write:
        code, doc = record(t, image, build(a.write)['ring'])
        (HERE / 'body.bin').write_bytes(code)
        (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')
    doc = saved(t)
    print(f'saved packet: {START:#x} {SIZE} bytes, {doc["raw_equal_bytes"]} raw-equal, '
          f'{len(doc["relocations"])} fields bound, every other flipped byte rejected')
    if a.rebuild:
        for tag in 'ab':
            item = build(a.rebuild / tag)['ring']
            require(record(t, image, item) == ((HERE / 'body.bin').read_bytes(), doc), 'rebuild differs')
            print('build', tag, 'equals the saved packet; unwind', doc['unwind'])
        controls(t, image, a.rebuild, item)


if __name__ == '__main__':
    main()
